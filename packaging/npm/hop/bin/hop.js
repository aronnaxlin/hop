#!/usr/bin/env node
// Runs hop's own binary, from the package npm installed for this platform
// (@aronnaxlin/hop-<platform>-<arch>). Nothing here but finding it: stdin,
// stdout and stderr are hop's, so `hop mcp` speaks MCP over them as it is.
"use strict";
const { spawn } = require("child_process");

const platforms = {
  "linux-x64": "linux-x64", "linux-arm64": "linux-arm64",
  "darwin-x64": "darwin-x64", "darwin-arm64": "darwin-arm64",
  "win32-x64": "win32-x64", "win32-arm64": "win32-arm64",
};

function binary() {
  if (process.env.HOP_BINARY) return process.env.HOP_BINARY;
  const key = platforms[`${process.platform}-${process.arch}`];
  if (!key) {
    throw new Error(`hop has no build for ${process.platform}-${process.arch}; see https://github.com/aronnaxlin/hop/releases`);
  }
  const exe = process.platform === "win32" ? "hop.exe" : "hop";
  try {
    return require.resolve(`@aronnaxlin/hop-${key}/bin/${exe}`);
  } catch {
    throw new Error(`@aronnaxlin/hop-${key} isn't installed. It's an optional dependency: reinstall without --no-optional (or --omit=optional), or download hop from https://github.com/aronnaxlin/hop/releases`);
  }
}

let bin;
try {
  bin = binary();
} catch (err) {
  console.error(`hop: ${err.message}`);
  process.exit(1);
}
const child = spawn(bin, process.argv.slice(2), { stdio: "inherit", windowsHide: true });
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(sig, () => { try { child.kill(sig); } catch {} });
}
child.on("error", (err) => { console.error(`hop: ${err.message}`); process.exit(1); });
child.on("exit", (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  else process.exit(code ?? 1);
});
