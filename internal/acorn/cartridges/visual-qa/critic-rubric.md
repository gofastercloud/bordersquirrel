# Blind Visual QA Critic Rubric (`visual-qa`)

Evaluate every exploratory Visual QA pack cold. Classify every finding strictly as `BLOCKING` or `ADVISORY`.

## BLOCKING (Fails QA Gate)
1. **Broken Multi-Step User Journey**: Any core user flow fails to complete, throws an uncaught `pageerror`, or returns unexpected HTTP 4xx/5xx responses.
2. **Viewport Overflow or Clipping**: Horizontal scroll (`scrollWidth > clientWidth + 1`) or clipped interactive controls at desktop (`1440x900`), tablet (`768x1024`), mobile (`390x844`), or `200%` zoom.
3. **WCAG 2.2 Keyboard Traversal Failure**: Unreachable controls, keyboard focus traps, missing visible focus indicator, or broken Escape/Enter dismissal.
4. **Severe Layout Shift (CLS > 0.1)**: Visible content jumping during load or state transitions.
5. **Missing State Coverage**: Empty, loading, error, or overflow states untested or visually broken in light/dark themes.

## ADVISORY (Logged, Does Not Block)
1. **Minor Visual Polish**: Sub-pixel alignment or non-blocking spacing variance between light and dark themes.
2. **Playwright Unavailable**: When headless Chromium is unavailable locally, static checks run and browser journeys are logged as skipped (`ADVISORY`).
