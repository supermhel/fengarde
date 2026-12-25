/** True only in `vite build --mode demo` (see vite.config.ts). A compile-time constant: in the normal build every
 *  `if (DEMO)` branch is removed from the bundle.
 *
 *  An `import()` of a demo file has to test `import.meta.env.VITE_DEMO === "1"` itself, not this constant: the bundler
 *  collects the files to emit before it carries a constant from one module into another, so behind `DEMO` the normal
 *  build still emitted the recording, a file of 930 KB that nothing loads. `check_console_build.py --normal` finds it. */
export const DEMO: boolean = import.meta.env.VITE_DEMO === "1";
