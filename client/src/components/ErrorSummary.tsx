import { useEffect, useRef, type ReactNode } from 'react';

/** One thing the user must fix. `field` is the id of the input it belongs to, when there is one. */
export interface Problem {
  message: string;
  field?: string;
}

const TITLE_PREFIX = 'Error: ';

/**
 * Shown above the page content after a failed submit. It takes focus so a screen reader
 * announces it, links to the field that needs a change, and puts "Error: " in front of the
 * page title until the problem is cleared.
 */
export function ErrorSummary({ problem }: { problem: Problem | null }) {
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (problem) box.current?.focus();
  }, [problem]);

  useEffect(() => {
    if (!problem) return;
    const original = document.title;
    document.title = TITLE_PREFIX + original;
    return () => {
      if (document.title === TITLE_PREFIX + original) document.title = original;
    };
  }, [problem]);

  if (!problem) return null;
  const { field, message } = problem;
  return (
    <div ref={box} className="notice error error-summary" role="alert" tabIndex={-1} aria-labelledby="error-summary-title">
      <h2 id="error-summary-title">There is a problem</h2>
      <ul>
        <li>
          {field ? (
            <a
              href={`#${field}`}
              onClick={(event) => {
                event.preventDefault();
                document.getElementById(field)?.focus();
              }}
            >
              {message}
            </a>
          ) : (
            message
          )}
        </li>
      </ul>
    </div>
  );
}

/** The same message, beside the field it belongs to. Render it right after the field's label. */
export function FieldError({ id, problem }: { id: string; problem: Problem | null }): ReactNode {
  if (!problem || problem.field !== id) return null;
  return (
    <p className="field-error" id={`${id}-error`}>
      {problem.message}
    </p>
  );
}

/** Attributes that tie an input to its FieldError. Spread them onto the input. */
export function fieldAria(id: string, problem: Problem | null) {
  return problem?.field === id ? ({ 'aria-invalid': true, 'aria-describedby': `${id}-error` } as const) : {};
}
