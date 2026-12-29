# Debugging the console: a build with readable code

For developers of the console (`services/ws7-dashboard/app`). The console that ships is minified: short names, no line
breaks, no source maps. To follow an error in a build, make one with readable code (Node 22 and npm):

```sh
make console-readable
```

Without `make`:

```sh
cd services/ws7-dashboard/app
npm ci
npx vite build --sourcemap --minify false --outDir dist-readable --emptyOutDir
```

The result is in `services/ws7-dashboard/app/dist-readable/` (git-ignored). Names and line breaks are kept, and the
source maps lead the browser's developer tools back to the TypeScript files. To use it with a running demo stack
(`make up`; its console on `localhost:8080` answers the requests under `/api`):

```sh
cd services/ws7-dashboard/app
npx vite preview --outDir dist-readable     # http://localhost:4173
```

While you change code, `npm run dev` is the shorter way: it shows readable code too and reloads by itself. The readable
build is for what appears only in a built console. React itself stays in its production version, whose names are short
in the package already.

**It is never published.** The Docker image is made with `npm run build`, the demo on the project site with
`npm run build:demo`, and both have no source maps. `tools/check_console_build.py` fails when one is anywhere under
`docs/`, and `tools/test_console_readable_build.py` makes all three builds and checks them (both in the fast gate).
