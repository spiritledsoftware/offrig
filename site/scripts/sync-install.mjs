import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const siteDir = resolve(scriptDir, "..");
const repoInstall = resolve(siteDir, "..", "install.sh");
const publicInstall = resolve(siteDir, "public", "install.sh");

if (!existsSync(repoInstall)) {
  throw new Error(`Expected root installer at ${repoInstall}`);
}

mkdirSync(dirname(publicInstall), { recursive: true });
copyFileSync(repoInstall, publicInstall);
