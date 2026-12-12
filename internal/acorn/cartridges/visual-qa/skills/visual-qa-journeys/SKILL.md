---
name: visual-qa-journeys
description: Exploratory multi-step Visual QA across desktop/tablet/mobile viewports, light/dark themes, zoom scaling, WCAG 2.2 keyboard traversal, CLS, and edge states.
---

# Visual QA Journeys

1. **Viewport & Theme Matrix**: Exercise every journey at `1440x900` (desktop), `768x1024` (tablet), and `390x844` (mobile) in both light and dark `prefers-color-scheme`, plus `150%`/`200%` zoom.
2. **State Matrix**: Trigger and screenshot empty, loading, error, and long-text/overflow states.
3. **WCAG 2.2 Keyboard Traversal**: Walk every interactive control using `Tab`, `Shift+Tab`, `Enter`, `Space`, and `Escape`; verify visible `:focus-visible` rings and zero focus traps.
4. **Visual-Diff & CLS**: Record Cumulative Layout Shift (`CLS <= 0.1`) and compare against baseline screenshots when present.
5. **Deliverables**: Write annotated screenshot packs and concise repro tickets under `visual-qa/`.
