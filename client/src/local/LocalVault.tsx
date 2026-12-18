import { useCallback, useEffect, useRef, useState, type FormEvent, type RefObject } from 'react';
import { Copy, Download, LockKeyhole, Plus, Trash2, Upload, X } from 'lucide-react';
import { ClipboardGuard } from './clipboard';
import { downloadFile } from './files';
import { describePersistence, loadWorkspaceSnapshot, requestPersistence, saveWorkspace, StorageFullError, WorkspaceConflictError } from './workspace';
import { ErrorSummary, FieldError, fieldAria, type Problem } from '../components/ErrorSummary';
import { createVault, MAX_VAULT_BYTES, parseVault, putEntry, recoverVault, recoveryShares, rekeyVault, rotatePassphrase, sealData, serializeVault, unlockVault, type Entry, type VaultFile, type VaultSession } from './vault';
import './local.css';

const sections = ['Status', 'Secrets', 'Keys', 'Audit'] as const;
/** How an imported file proves it opens: its own passphrase, or recovery shares plus a new passphrase for it. */
type ImportProof = { kind: 'passphrase'; secret: string } | { kind: 'shares'; shares: string[]; next: string; confirmation: string };
function shareLines(text: string) { return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean); }
type Section = typeof sections[number];
function count(total: number) { return `${total} ${total === 1 ? 'entry' : 'entries'}`; }
/** An error that belongs to one input, so the error summary can link to it. */
class FieldProblem extends Error {
  constructor(text: string, readonly field: string) { super(text); this.name = 'FieldProblem'; }
}
function message(error: unknown) { return error instanceof Error ? error.message : 'The operation could not finish.'; }

export function LocalVault() {
  const [file, setFile] = useState<VaultFile | null>(null);
  const [session, setSession] = useState<VaultSession | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [section, setSection] = useState<Section>('Status');
  const [problem, setProblem] = useState<Problem | null>(null);
  const [storageNote, setStorageNote] = useState('');
  const persistAsked = useRef(false);
  const ledgerHeading = useRef<HTMLHeadingElement>(null);
  const unlockHeading = useRef<HTMLHeadingElement>(null);
  // Deleting removes the control that had focus, so focus moves to the heading of what is left.
  const [focusTarget, setFocusTarget] = useState<'ledger' | 'unlock' | null>(null);
  useEffect(() => {
    if (!focusTarget) return;
    (focusTarget === 'ledger' ? ledgerHeading : unlockHeading).current?.focus();
    setFocusTarget(null);
  }, [focusTarget]);
  function setError(text: string, field?: string) { setProblem(text ? { message: text, field } : null); }
  const [status, setStatus] = useState('');
  const [pass, setPass] = useState('');
  const [nextPass, setNextPass] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [rekeyPass, setRekeyPass] = useState('');
  const [rekeyConfirmation, setRekeyConfirmation] = useState('');
  const [path, setPath] = useState('');
  const [value, setValue] = useState('');
  const [editing, setEditing] = useState<string | undefined>();
  const [revealed, setRevealed] = useState<string | null>(null);
  const [shares, setShares] = useState<string[]>([]);
  const [recovery, setRecovery] = useState('');
  const [recovering, setRecovering] = useState(false);
  const [dialog, setDialog] = useState(false);
  const [idleMinutes, setIdleMinutes] = useState(5);
  const [hideLock, setHideLock] = useState(true);
  const [changes, setChanges] = useState(false);
  const [backupSeen, setBackupSeen] = useState(() => { try { return sessionStorage.getItem('vaultmesh-backup') === 'seen'; } catch { return false; } });
  const [audit, setAudit] = useState<string[]>([]);
  const revision = useRef(0);
  const epoch = useRef(0);
  const liveSession = useRef<VaultSession | null>(null);
  const activity = useRef(Date.now());
  const clipboard = useRef<ClipboardGuard | null>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const exportButton = useRef<HTMLButtonElement>(null);
  const pathInput = useRef<HTMLInputElement>(null);
  const isDisabled = !loaded || busy;

  const lock = useCallback(() => {
    epoch.current += 1;
    liveSession.current?.key.fill(0); liveSession.current = null;
    setSession(null); setPath(''); setValue(''); setEditing(undefined); setRevealed(null);
    setPass(''); setNextPass(''); setConfirmation(''); setRekeyPass(''); setRekeyConfirmation(''); setShares([]); setRecovery(''); setRecovering(false); setAudit([]);
    setStatus(`Vault locked. The key was zeroed and decrypted entries, form fields, recovery shares and the activity list were removed from this page.${clipboard.current?.pending ? ' A copied value stays on the clipboard until its 30 second clear.' : ''}`);
  }, []);

  useEffect(() => {
    let active = true;
    void loadWorkspaceSnapshot<VaultFile>().then((saved) => {
      const restored = saved.data === null ? null : parseVault(JSON.stringify(saved.data), 'Saved vault');
      if (active) { revision.current = saved.revision; setFile(restored); }
    }).catch((reason) => { if (active) { setBlocked(true); setError(`Saved vault could not be loaded. Writes are blocked to preserve it. ${message(reason)}`); } })
      .finally(() => { if (active) setLoaded(true); });
    return () => { active = false; epoch.current += 1; liveSession.current?.key.fill(0); liveSession.current = null; };
  }, []);

  useEffect(() => {
    if (!session) return;
    activity.current = Date.now();
    const touch = () => { activity.current = Date.now(); };
    const hidden = () => { if (hideLock && document.visibilityState === 'hidden') lock(); };
    document.addEventListener('pointerdown', touch); document.addEventListener('keydown', touch); document.addEventListener('visibilitychange', hidden);
    const timer = window.setInterval(() => { if (Date.now() - activity.current >= idleMinutes * 60_000) lock(); }, 1000);
    return () => { clearInterval(timer); document.removeEventListener('pointerdown', touch); document.removeEventListener('keydown', touch); document.removeEventListener('visibilitychange', hidden); };
  }, [session, idleMinutes, hideLock, lock]);

  function adopt(next: VaultSession) {
    if (liveSession.current && liveSession.current.key !== next.key) liveSession.current.key.fill(0);
    liveSession.current = next; setSession(next); activity.current = Date.now();
  }
  async function run(action: (operation: number) => Promise<void>, field?: string) {
    const operation = epoch.current; setBusy(true); setError(''); setStatus('');
    try { await action(operation); }
    catch (reason) { setError(message(reason), reason instanceof FieldProblem ? reason.field : reason instanceof StorageFullError || reason instanceof WorkspaceConflictError ? undefined : field); }
    finally { setBusy(false); }
  }
  function current(operation: number) { if (epoch.current !== operation) throw new Error('The vault was locked before the operation finished. Unlock it again.'); }
  async function persist(next: VaultFile | null, operation: number) {
    current(operation);
    if (blocked) throw new Error('Reload saved vault before making changes.');
    try { revision.current = await saveWorkspace(next, { expectedRevision: revision.current }); }
    catch (reason) {
      if (reason instanceof WorkspaceConflictError) { lock(); setBlocked(true); }
      throw reason;
    }
    if (!persistAsked.current) {
      persistAsked.current = true;
      void requestPersistence().then((result) => setStorageNote(describePersistence(result)));
    }
    current(operation); setFile(next); setChanges(true);
  }
  function record(action: string) { setAudit((previous) => [`${new Date().toISOString()} ${action}`, ...previous].slice(0, 50)); }
  async function open(event: FormEvent) {
    event.preventDefault();
    if (!file && (pass !== confirmation)) { setError('Passphrase confirmation does not match. Type the same passphrase in both fields.', 'vault-confirm'); return; }
    await run(async (operation) => {
      let opened: VaultSession | undefined;
      try {
        if (file) {
          const saved = await loadWorkspaceSnapshot<VaultFile>();
          current(operation);
          if (saved.revision !== revision.current) { setBlocked(true); throw new WorkspaceConflictError(); }
          opened = await unlockVault(file, pass);
        } else {
          const created = await createVault(pass); opened = created.session;
          await persist(created.file, operation);
        }
        current(operation); adopt(opened); setSection('Secrets'); setPass(''); setConfirmation(''); setStatus('Vault unlocked.'); record('Vault unlocked');
      } catch (reason) { opened?.key.fill(0); throw reason; }
    }, 'vault-pass');
  }
  async function saveEntry(event: FormEvent) {
    event.preventDefault(); if (!file || !session) return;
    await run(async (operation) => {
      const data = putEntry(session.data, path, value, editing);
      const next = await sealData(file, session.key, data);
      await persist(next, operation); adopt({ key: session.key, data }); setPath(''); setValue(''); setEditing(undefined); setStatus('Secret encrypted and saved.'); record('Secret saved');
    }, 'secret-path');
  }
  function removeEntry(entry: Entry) {
    if (!file || !session || !window.confirm(`Delete ${entry.path}? Export an encrypted backup first. This cannot be undone.`)) return;
    void run(async (operation) => {
      const data = { ...session.data, entries: session.data.entries.filter((item) => item.id !== entry.id) };
      await persist(await sealData(file, session.key, data), operation); adopt({ key: session.key, data }); setRevealed(null);
      setPath(''); setValue(''); setEditing(undefined); setStatus('Secret deleted.'); record('Secret deleted'); setFocusTarget('ledger');
    });
  }
  async function copy(text: string) {
    if (!navigator.clipboard) throw new Error('Clipboard is unavailable. Select and copy the visible value manually.');
    clipboard.current ??= new ClipboardGuard(navigator.clipboard, () => setError('The clipboard could not be cleared. Clear it manually.'));
    await clipboard.current.copy(text); setStatus('Copied. The clipboard is cleared after 30 seconds, even if the vault locks. If this tab is hidden then, the clear runs when you return to it.');
  }
  return <div className="frame local-vault">
    <aside className="rail"><div className="rail-brand"><h1 className="brand-name">VaultMesh</h1><p className="brand-subtitle">An encrypted notebook for secrets on this device.</p></div>
      <nav className="rail-nav" aria-label="Sections"><ul>{sections.map((item) => <li key={item}><button className="rail-link" type="button" aria-current={section === item ? 'page' : undefined} onClick={() => setSection(item)}><span>{item}</span><span className="rail-count">{item === 'Secrets' ? session?.data.entries.length ?? 'Locked' : item === 'Audit' ? audit.length : session ? 'Open' : 'Locked'}</span></button></li>)}</ul></nav>
      <div className="rail-foot">Local encrypted workspace<br />No account or server</div></aside>
    <main className="app-main">
      <header className="topbar"><div><h2 className="page-title">{section}</h2><p className="page-lede">Your data stays in this browser.</p><p className="hint">No requests to other hosts. This is an encrypted notebook for secrets, not an audited password manager.</p></div>
        <div className="topbar-actions"><button ref={opener} className="btn" type="button" disabled={isDisabled} onClick={() => setDialog(true)}><Upload size={16} aria-hidden="true" />Import vault</button>
          <button ref={exportButton} className="btn" type="button" disabled={!file || isDisabled} onClick={() => { if (!file) return; try { downloadFile('vaultmesh-encrypted.json', serializeVault(file), 'application/json'); setBackupSeen(true); try { sessionStorage.setItem('vaultmesh-backup', 'seen'); } catch { /* Backup remains usable without session storage. */ } setStatus('Encrypted vault exported. Keep the passphrase or recovery shares separately.'); } catch (reason) { setError(message(reason)); } }}><Download size={16} aria-hidden="true" />Export vault</button>
          <button className="btn btn-secondary" type="button" disabled={!session} onClick={lock}><LockKeyhole size={16} aria-hidden="true" />Lock vault</button></div>
      </header>
      {changes && !backupSeen && <p className="hint local-backup"><a href="#vault-backup" onClick={(event) => { event.preventDefault(); exportButton.current?.focus(); }}>Keep an encrypted backup outside this browser</a>. Browser data can be cleared.</p>}
      <ErrorSummary problem={problem} />
      {storageNote && <p className="hint local-storage-note">{storageNote}</p>}
      <p role="status" className="local-status">{status || (!loaded ? 'Loading encrypted workspace.' : session ? 'Unlocked. Decrypted data is held in memory.' : 'Locked. Only ciphertext is stored.')}</p>
      {blocked && <button className="btn" type="button" disabled={busy} onClick={() => void run(async () => {
        lock(); const saved = await loadWorkspaceSnapshot<VaultFile>(); const parsed = saved.data === null ? null : parseVault(JSON.stringify(saved.data), 'Saved vault');
        revision.current = saved.revision; setFile(parsed); setBlocked(false); setStatus('Saved encrypted vault reloaded. Unlock it to continue.');
      })}>Reload saved vault</button>}
      <div className="section">
        {!session && <section className="panel" aria-labelledby="unlock-title"><div className="panel-heading"><h3 id="unlock-title" ref={unlockHeading} tabIndex={-1}>{file ? 'Unlock encrypted vault' : 'Create your encrypted vault'}</h3></div>
          <form onSubmit={(event) => void open(event)}><label>Passphrase<input id="vault-pass" {...fieldAria('vault-pass', problem)} type="password" autoComplete={file ? 'current-password' : 'new-password'} minLength={12} maxLength={1024} required value={pass} disabled={isDisabled || blocked} onChange={(event) => setPass(event.target.value)} /></label><FieldError id="vault-pass" problem={problem} />
            {!file && <><label>Confirm passphrase<input id="vault-confirm" {...fieldAria('vault-confirm', problem)} type="password" autoComplete="new-password" required minLength={12} value={confirmation} disabled={isDisabled || blocked} onChange={(event) => setConfirmation(event.target.value)} /></label><FieldError id="vault-confirm" problem={problem} /></>}
            <p className="hint">Use at least 12 characters, not one repeated character or a simple sequence. The passphrase is never saved. Keep an encrypted export and three recovery shares to recover without it.</p>
            <button className="btn btn-primary" disabled={isDisabled || blocked} type="submit">{busy ? 'Working' : file ? 'Unlock vault' : 'Create vault'}</button></form>
          {file && <><button type="button" className="link-btn" disabled={isDisabled || blocked} onClick={() => setRecovering(!recovering)}>Recover with shares</button>{recovering && <form onSubmit={(event) => { event.preventDefault(); void run(async (operation) => {
            if (nextPass !== confirmation) throw new FieldProblem('Passphrase confirmation does not match. Type the same passphrase in both fields.', 'recover-confirm');
            const restored = await recoverVault(file, shareLines(recovery), nextPass);
            try { await persist(restored.file, operation); adopt(restored.session); setPass(''); setRecovery(''); setNextPass(''); setConfirmation(''); setRecovering(false); setStatus('Vault recovered with a new passphrase. Export a fresh backup.'); } catch (reason) { restored.session.key.fill(0); throw reason; }
          }, 'recover-shares'); }}><label>Recovery shares, one per line<textarea id="recover-shares" {...fieldAria('recover-shares', problem)} aria-label="Recovery shares, one per line" value={recovery} rows={5} autoComplete="off" spellCheck={false} onChange={(event) => setRecovery(event.target.value)} /></label><FieldError id="recover-shares" problem={problem} /><label>New recovery passphrase<input id="recover-pass" {...fieldAria('recover-pass', problem)} type="password" minLength={12} maxLength={1024} required autoComplete="new-password" value={nextPass} onChange={(event) => setNextPass(event.target.value)} /></label><FieldError id="recover-pass" problem={problem} /><label>Confirm recovery passphrase<input id="recover-confirm" {...fieldAria('recover-confirm', problem)} type="password" required autoComplete="new-password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} /></label><FieldError id="recover-confirm" problem={problem} /><button className="btn btn-primary" type="submit" disabled={isDisabled || blocked}>Recover vault</button></form>}</>}
        </section>}
        {session && section === 'Secrets' && <>
          <section className="panel" aria-labelledby="secrets-title"><div className="panel-heading"><h3 id="secrets-title" ref={ledgerHeading} tabIndex={-1}>Encrypted secret ledger</h3><span className="mono">{session.data.entries.length} {session.data.entries.length === 1 ? 'entry' : 'entries'}</span></div>
            {!session.data.entries.length ? <p>No secrets yet. Add a path and value below.</p> : <div className="table-scroll" role="region" tabIndex={0} aria-label="Encrypted secret inventory"><table><thead><tr><th scope="col">Index</th><th scope="col">Path</th><th scope="col">Updated</th><th scope="col">Actions</th></tr></thead><tbody>{session.data.entries.map((entry, index) => <tr key={entry.id}><td className="mono">{String(index + 1).padStart(2, '0')}</td><th scope="row" className="mono local-wrap">{entry.path}</th><td className="mono">{new Date(entry.updatedAt).toISOString().slice(0, 10)}</td><td><div className="button-row"><button className="btn" type="button" disabled={isDisabled} onClick={() => setRevealed(revealed === entry.id ? null : entry.id)}>{revealed === entry.id ? 'Hide' : 'Inspect'}<span className="sr-only"> {entry.path}</span></button><button className="btn" type="button" disabled={isDisabled || blocked} onClick={() => { setEditing(entry.id); setPath(entry.path); setValue(entry.value); setRevealed(null); pathInput.current?.focus(); }}>Edit<span className="sr-only"> {entry.path}</span></button><button className="btn btn-danger" type="button" disabled={isDisabled || blocked} onClick={() => removeEntry(entry)}><Trash2 size={16} aria-hidden="true" /><span className="sr-only">Delete {entry.path}</span></button></div></td></tr>)}</tbody></table></div>}
            {session.data.entries.filter((entry) => entry.id === revealed).map((entry) => <section key={entry.id} className="local-reveal" aria-label={`Decrypted ${entry.path}`}><h3>{entry.path}</h3><pre className="local-wrap" tabIndex={0} role="region" aria-label="Decrypted secret value">{entry.value}</pre><button className="btn" type="button" disabled={isDisabled} onClick={() => void run(async () => copy(entry.value))}><Copy size={16} aria-hidden="true" />Copy value</button></section>)}
          </section>
          <section className="panel" aria-labelledby="entry-title"><div className="panel-heading"><h3 id="entry-title">{editing ? 'Edit secret' : 'Add secret'}</h3></div><form onSubmit={(event) => void saveEntry(event)}><label>Secret path<input id="secret-path" {...fieldAria('secret-path', problem)} ref={pathInput} value={path} required maxLength={200} autoComplete="off" onChange={(event) => setPath(event.target.value)} disabled={isDisabled || blocked} /></label><FieldError id="secret-path" problem={problem} /><label>Secret value<textarea aria-label="Secret value" value={value} maxLength={65536} rows={4} autoComplete="off" spellCheck={false} onChange={(event) => setValue(event.target.value)} disabled={isDisabled || blocked} /></label><div className="button-row"><button type="submit" className="btn btn-primary" disabled={isDisabled || blocked}><Plus size={16} aria-hidden="true" />Save secret</button>{editing && <button className="btn" type="button" onClick={() => { setEditing(undefined); setPath(''); setValue(''); }}>Cancel edit</button>}</div></form></section>
        </>}
        {session && section === 'Status' && <section className="panel" aria-labelledby="lock-title"><div className="panel-heading"><h3 id="lock-title">Lock settings</h3></div><div className="field"><label htmlFor="local-idle-minutes">Lock after inactivity</label><select id="local-idle-minutes" value={idleMinutes} onChange={(event) => setIdleMinutes(Number(event.target.value))}><option value={1}>1 minute</option><option value={5}>5 minutes</option><option value={15}>15 minutes</option></select></div><label className="check"><input type="checkbox" checked={hideLock} onChange={(event) => setHideLock(event.target.checked)} />Lock when this tab is hidden</label><p className="hint">Settings apply to this open page. Locking zeroes the key held in memory and removes decrypted entries, form fields, recovery shares and the activity list from this page. Text the browser already rendered can stay in memory until it is garbage collected. A copied value is cleared from the clipboard 30 seconds after copying, even after a lock. That clear needs this tab to be visible and focused, so it waits until you return.</p></section>}
        {file && section === 'Status' && <section className="panel" aria-labelledby="delete-vault-title"><div className="panel-heading"><h3 id="delete-vault-title">Saved vault</h3></div><p className="panel-note">Export an encrypted backup before deleting the saved copy. Exported files are kept separately.</p><button className="btn btn-danger" type="button" disabled={isDisabled || blocked} onClick={() => {
          if (!window.confirm('Delete the saved encrypted vault from this browser? Keep an exported backup first. This cannot be undone.')) return;
          void run(async (operation) => { await persist(null, operation); lock(); setChanges(false); setStatus('Saved encrypted vault deleted. You can create or import another vault.'); setFocusTarget('unlock'); });
        }}><Trash2 size={16} aria-hidden="true" />Delete vault</button></section>}
        {session && section === 'Keys' && <>
          <section className="panel" aria-labelledby="rotate-title"><div className="panel-heading"><h3 id="rotate-title">Rotate passphrase</h3></div><p className="panel-note">Re-wrap the same data key with a new salt and passphrase. Secret ciphertext stays unchanged. Older exported files still require their old passphrases.</p><form onSubmit={(event) => { event.preventDefault(); if (!file) return; void run(async (operation) => { if (nextPass !== confirmation) throw new FieldProblem('Passphrase confirmation does not match. Type the same passphrase in both fields.', 'rotate-confirm'); const next = await rotatePassphrase(file, session, nextPass); await persist(next, operation); setNextPass(''); setConfirmation(''); setStatus('Passphrase rotated. Export a new encrypted backup.'); record('Passphrase rotated'); }, 'rotate-pass'); }}><label>New passphrase<input id="rotate-pass" {...fieldAria('rotate-pass', problem)} type="password" minLength={12} maxLength={1024} required autoComplete="new-password" value={nextPass} onChange={(event) => setNextPass(event.target.value)} disabled={isDisabled || blocked} /></label><FieldError id="rotate-pass" problem={problem} /><label>Confirm new passphrase<input id="rotate-confirm" {...fieldAria('rotate-confirm', problem)} type="password" required autoComplete="new-password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} disabled={isDisabled || blocked} /></label><FieldError id="rotate-confirm" problem={problem} /><button className="btn btn-primary" type="submit" disabled={isDisabled || blocked}>Rotate passphrase</button></form></section>
          <section className="panel" aria-labelledby="rekey-title"><div className="panel-heading"><h3 id="rekey-title">Re-key vault</h3></div><p className="panel-note">Create a new data key and re-encrypt every secret with it in one save. Rotating the passphrase keeps the data key, so earlier recovery shares and backup files keep working. Re-keying ends that: recovery shares and backup files made before it will not open the vault as it is from now on. They still open the contents they held when they were made, so destroy any you no longer need. Afterwards create new recovery shares and export a new backup.</p><form onSubmit={(event) => { event.preventDefault(); if (!file) return; void run(async (operation) => {
            if (rekeyPass !== rekeyConfirmation) throw new FieldProblem('Passphrase confirmation does not match. Type the same passphrase in both fields.', 'rekey-confirm');
            if (!window.confirm(`Re-key this vault? Recovery shares and backup files made earlier will not open the vault as it is from now on. They still open the contents they held. This cannot be undone.`)) return;
            const next = await rekeyVault(file, session, rekeyPass); let adopted = false;
            try { await persist(next.file, operation); adopt(next.session); adopted = true; } finally { if (!adopted) next.session.key.fill(0); }
            setRekeyPass(''); setRekeyConfirmation(''); setShares([]); setBackupSeen(false); try { sessionStorage.removeItem('vaultmesh-backup'); } catch { /* The reminder is optional. */ }
            setStatus('Vault re-keyed. Recovery shares and backup files made earlier will not open the vault as it is now, though they still open their own contents. Create new recovery shares and export a new backup.'); record('Vault re-keyed');
          }, 'rekey-pass'); }}><label>Passphrase for the re-keyed vault<input id="rekey-pass" {...fieldAria('rekey-pass', problem)} type="password" minLength={12} maxLength={1024} required autoComplete="new-password" value={rekeyPass} onChange={(event) => setRekeyPass(event.target.value)} disabled={isDisabled || blocked} /></label><FieldError id="rekey-pass" problem={problem} /><label>Confirm passphrase for the re-keyed vault<input id="rekey-confirm" {...fieldAria('rekey-confirm', problem)} type="password" required autoComplete="new-password" value={rekeyConfirmation} onChange={(event) => setRekeyConfirmation(event.target.value)} disabled={isDisabled || blocked} /></label><FieldError id="rekey-confirm" problem={problem} /><button className="btn btn-danger" type="submit" disabled={isDisabled || blocked}>Re-key vault</button></form></section>
          <section className="panel" aria-labelledby="shares-title"><div className="panel-heading"><h3 id="shares-title">Recovery shares</h3></div><p className="panel-note">Any 3 of 5 shares recover this vault without the passphrase. Keep them separately and apart from encrypted exports. Shares are never saved in this browser. Each set has an ID and each share a checksum, so a mistyped share or one from another set is reported by line when you recover. Shares made before sets existed still work. A share set keeps recovering the same data key until the vault is re-keyed. Use three shares from one set.</p><button type="button" className="btn" disabled={isDisabled} onClick={() => { if (file) setShares(recoveryShares(file, session)); }}>Create recovery shares</button>{shares.length > 0 && <><p className="hint">Share set <span className="mono">{shares[0].split(':')[3]}</span>. Recover with three shares that show the same set ID.</p><ol className="local-shares">{shares.map((share, index) => <li key={share}><label>Recovery share {index + 1}<textarea aria-label={`Recovery share ${index + 1}`} readOnly value={share} rows={3} spellCheck={false} /></label><button className="btn" type="button" disabled={isDisabled} onClick={() => void run(async () => copy(share))}>Copy share {index + 1}</button></li>)}</ol><button className="btn" type="button" onClick={() => setShares([])}>Hide recovery shares</button></>}</section>
        </>}
        {section === 'Audit' && <section className="panel"><h3>Session activity</h3><p className="hint">Only actions from this unlocked session. This list is cleared on lock and is not a permanent or tamper-evident audit trail.</p><ul className="local-audit">{audit.map((item, index) => <li key={index} className="mono">{item}</li>)}</ul></section>}
      </div>
      {dialog && <ImportVault returnFocus={opener} close={() => setDialog(false)} importFile={async (imported, proof) => {
        const operation = epoch.current;
        if (blocked) throw new Error('Reload saved vault before importing over it.');
        if (imported.size > MAX_VAULT_BYTES) throw new FieldProblem(`${imported.name}: file must be at most 4 MiB. Choose a smaller file.`, 'import-file');
        let incoming: VaultFile;
        try { incoming = parseVault(await imported.text(), imported.name); }
        catch (reason) { throw new FieldProblem(message(reason), 'import-file'); }
        let stored = incoming; let incomingCount: number;
        if (proof.kind === 'passphrase') {
          if (!proof.secret) throw new FieldProblem(`Enter the passphrase for ${imported.name}. It is used once to check that the file opens.`, 'import-pass');
          let opened: VaultSession;
          try { opened = await unlockVault(incoming, proof.secret); }
          catch (reason) { throw new FieldProblem(`${imported.name} did not open. ${message(reason)} Check the passphrase. Your saved vault was not changed.`, 'import-pass'); }
          incomingCount = opened.data.entries.length; opened.key.fill(0);
        } else {
          if (!proof.shares.length) throw new FieldProblem(`Enter three recovery shares for ${imported.name}, one per line.`, 'import-shares');
          if (proof.next !== proof.confirmation) throw new FieldProblem('New passphrase confirmation does not match. Type the same passphrase in both fields. Your saved vault was not changed.', 'import-confirm');
          let restored: { file: VaultFile; session: VaultSession };
          try { restored = await recoverVault(incoming, proof.shares, proof.next); }
          catch (reason) { throw new FieldProblem(`${message(reason)} Your saved vault was not changed.`, 'import-shares'); }
          // The shares rebuild the data key; the file is saved wrapped with the new passphrase and stays locked.
          incomingCount = restored.session.data.entries.length; restored.session.key.fill(0); stored = restored.file;
        }
        if (file) {
          const saved = session ? `the saved vault (${count(session.data.entries.length)})` : 'the saved vault, which is locked so its entries cannot be counted,';
          if (!window.confirm(`Replace ${saved} with ${imported.name} (${count(incomingCount)})? Export a backup first. This cannot be undone.`)) return false;
        }
        await persist(stored, operation); lock(); setSection('Status');
        setStatus(proof.kind === 'passphrase'
          ? `Encrypted vault imported with ${count(incomingCount)}. Unlock it with its passphrase or recovery shares.`
          : `Encrypted vault imported with ${count(incomingCount)} using recovery shares. Unlock it with the new passphrase and export a fresh backup. The same shares still recover it.`);
        return true;
      }} />}
    </main>
  </div>;
}

function ImportVault({ close, importFile, returnFocus }: { close: () => void; importFile: (file: File, proof: ImportProof) => Promise<boolean>; returnFocus: RefObject<HTMLButtonElement | null> }) {
  const root = useRef<HTMLDivElement>(null);
  const [selected, setSelected] = useState<File | null>(null);
  const [mode, setMode] = useState<ImportProof['kind']>('passphrase');
  const [secret, setSecret] = useState('');
  const [shares, setShares] = useState('');
  const [next, setNext] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [problem, setProblem] = useState<Problem | null>(null); const [busy, setBusy] = useState(false);
  const setError = (text: string, field?: string) => setProblem(text ? { message: text, field } : null);
  useEffect(() => {
    const restoreOverflow = document.body.style.overflow; document.body.style.overflow = 'hidden'; root.current?.focus();
    const contain = () => { if (!root.current?.contains(document.activeElement)) root.current?.focus(); };
    document.addEventListener('focusin', contain);
    return () => { document.removeEventListener('focusin', contain); document.body.style.overflow = restoreOverflow; returnFocus.current?.focus(); };
  }, [returnFocus]);
  useEffect(() => { if (!root.current?.contains(document.activeElement)) root.current?.focus(); }, [busy]);
  return <div className="local-modal-backdrop"><div className="panel local-modal" role="dialog" aria-modal="true" aria-labelledby="import-title" tabIndex={-1} ref={root} onKeyDown={(event) => {
    if (event.key === 'Escape' && !busy) { event.preventDefault(); close(); }
    if (event.key === 'Tab') {
      const controls = Array.from(root.current?.querySelectorAll<HTMLElement>('button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex="0"]') ?? []);
      const first = controls[0]; const last = controls.at(-1);
      if (!first || !last) { event.preventDefault(); return; }
      if (event.shiftKey && (document.activeElement === first || document.activeElement === root.current)) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && (document.activeElement === last || document.activeElement === root.current)) { event.preventDefault(); first.focus(); }
    }
  }}><div className="panel-heading"><h3 id="import-title">Import encrypted vault</h3><button type="button" className="btn-icon" disabled={busy} aria-label="Close import" onClick={close}><X size={16} aria-hidden="true" /></button></div>
    <ErrorSummary problem={problem} />
    <form onSubmit={(event) => {
      event.preventDefault(); if (!selected) { setError('Choose an encrypted vault JSON file to import.', 'import-file'); return; }
      const proof: ImportProof = mode === 'passphrase' ? { kind: 'passphrase', secret } : { kind: 'shares', shares: shareLines(shares), next, confirmation };
      setBusy(true); setError(''); void importFile(selected, proof).then((imported) => { if (imported) close(); }).catch((reason) => setError(message(reason), reason instanceof FieldProblem ? reason.field : undefined)).finally(() => setBusy(false));
    }}>
      <div className="local-modal-scroll" role="region" tabIndex={0} aria-label="Encrypted vault import"><p className="panel-note">Choose a version 1 encrypted vault JSON file, up to 4 MiB, and open it with its passphrase or with three recovery shares from one set. The file is opened once in this page to prove it works before it replaces the saved vault. Nothing is uploaded, and the vault stays locked afterwards.</p><label>Encrypted vault JSON<input id="import-file" {...fieldAria('import-file', problem)} type="file" accept=".json,application/json" disabled={busy} onChange={(event) => setSelected(event.target.files?.[0] ?? null)} /></label><FieldError id="import-file" problem={problem} />
        <label>Open this file with<select value={mode} disabled={busy} onChange={(event) => { setMode(event.target.value as ImportProof['kind']); setError(''); }}><option value="passphrase">Its passphrase</option><option value="shares">Recovery shares and a new passphrase</option></select></label>
        {mode === 'passphrase'
          ? <><label>Passphrase for this file<input id="import-pass" {...fieldAria('import-pass', problem)} type="password" autoComplete="off" maxLength={1024} value={secret} disabled={busy} onChange={(event) => setSecret(event.target.value)} /></label><FieldError id="import-pass" problem={problem} /></>
          : <><label>Recovery shares for this file, one per line<textarea id="import-shares" {...fieldAria('import-shares', problem)} value={shares} rows={5} autoComplete="off" spellCheck={false} disabled={busy} onChange={(event) => setShares(event.target.value)} /></label><FieldError id="import-shares" problem={problem} />
            <p className="hint">Use three shares from one set. The file is saved wrapped with the new passphrase, and the same shares keep recovering it.</p>
            <label>New passphrase for this file<input type="password" autoComplete="new-password" maxLength={1024} value={next} disabled={busy} onChange={(event) => setNext(event.target.value)} /></label>
            <label>Confirm new passphrase for this file<input id="import-confirm" {...fieldAria('import-confirm', problem)} type="password" autoComplete="new-password" maxLength={1024} value={confirmation} disabled={busy} onChange={(event) => setConfirmation(event.target.value)} /></label><FieldError id="import-confirm" problem={problem} /></>}
        </div>
      <div className="button-row"><button className="btn" type="button" disabled={busy} onClick={close}>Cancel</button><button className="btn btn-primary" type="submit" disabled={busy}>Import vault</button></div>
    </form></div></div>;
}
