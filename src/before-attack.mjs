// What someone needs to hear when their first crash test can't start: what's missing, how to get it on this
// computer, and what works without it. Docker comes first, so nobody makes a key only to learn Docker is missing.
export const tryItFree = "To see a crash test first, without a key or any cost: npx crumplelab attack --agent mock-reckless";

export function dockerProblem(probe, platform = process.platform) {
  if (probe.status === 0) return null;
  const meanwhile = "Without Docker you can already check your setup: npx crumplelab scan";
  if (probe.error?.code === "ENOENT") {
    const get = platform === "darwin" ? "Install Docker Desktop (https://docs.docker.com/desktop/) or Colima, start it, and run this again."
      : platform === "win32" ? "Install Docker Desktop (https://docs.docker.com/desktop/), start it, and run this again."
      : "Install Docker (https://docs.docker.com/engine/install/), start it, and run this again.";
    return { title: "The crash test needs Docker, and it isn't installed here.", lines: [get, meanwhile] };
  }
  const start = platform === "darwin" ? "Open Docker Desktop (or run `colima start`), wait until it's ready, and run this again."
    : platform === "win32" ? "Open Docker Desktop, wait until it's ready, and run this again."
    : "Start it (`sudo systemctl start docker`) and run this again. If it's already running, your user may not be allowed to use it: `docker info` says why.";
  return { title: "Docker isn't answering.", lines: [start, meanwhile] };
}

// Both ways read the token from a prompt or the clipboard, so it never lands in the shell's history.
export function claudeKeyHelp(platform = process.platform) {
  const save = platform === "darwin" ? ["  mkdir -p ~/.config/crumplelab && pbpaste > ~/.config/crumplelab/token && chmod 600 ~/.config/crumplelab/token"]
    : platform === "win32" ? ['  $env:CLAUDE_CODE_OAUTH_TOKEN = Read-Host "Paste the token"     (PowerShell; lasts until you close the window)']
    : ['  printf "Paste the token: "; read -r CLAUDE_CODE_OAUTH_TOKEN; export CLAUDE_CODE_OAUTH_TOKEN     (lasts until you close the terminal)'];
  return ["Run `claude setup-token`, copy the token it prints, then run:", ...save, "Or set ANTHROPIC_API_KEY yourself. Each trap costs a few cents of API usage.", tryItFree];
}
