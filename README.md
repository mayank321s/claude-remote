# Claude Remote

Drive Claude Code on this machine from a phone browser. Built on the Claude Agent SDK.

## One-time setup

The server runs Claude Code itself, so Claude Code must be signed in on this machine
(the desktop app's sign-in does not count):

```powershell
npm install -g @anthropic-ai/claude-code
```

```powershell
claude
```

Then type `/login` inside it. Alternatively, start the server with `ANTHROPIC_API_KEY` set.

## Run

```powershell
npm start
```

It listens on `http://127.0.0.1:8787`. The login password is generated on first start and
saved in `.password` in this folder. Delete that file and restart to get a new one, or set
`CLAUDE_REMOTE_PASSWORD` yourself.

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8787` | Port to listen on |
| `HOST` | `127.0.0.1` | Set `0.0.0.0` only for direct LAN access |
| `CLAUDE_REMOTE_PASSWORD` | generated | Login password |

## Reach it from your phone

Pick one. The server stays bound to localhost; the tunnel connects to it.

- **Tailscale (private, recommended):** install Tailscale on the PC and phone, then
  `tailscale serve 8787` and open the `https://<pc-name>.<tailnet>.ts.net` address it prints.
- **ngrok (public URL):** `ngrok http 8787` and open the `https://…ngrok…` address.
- **Cloudflare Tunnel (public URL):** `cloudflared tunnel --url http://localhost:8787`.

With a public URL the password is the only thing between the internet and a tool that can
run commands on this PC. Keep it long, and stop the tunnel when you are not using it.

On the phone, use the browser's "Add to Home screen" to get an app-like icon.

## What it does

- Start a session in any folder (browse drives or type a path; recent folders are listed).
- Live streaming of Claude's reply, thinking, tool calls and tool output.
- Approve / always allow / deny each tool call, and answer Claude's multiple-choice questions.
- Stop a running turn, queue more messages, attach photos, use `/` commands.
- Choose the model and effort when starting a session, and switch them or the permission mode mid-session.
- Sessions keep running if the phone disconnects; reopening replays what you missed.
- History tab resumes any past Claude Code session on this machine; pin the ones you want kept on top.
- Search active and past sessions by title or folder.

## Limits

- No push notifications: the phone only shows approvals while the page is open
  (the tab title shows a count, and the phone vibrates if the page is in the background).
- Live sessions are held in memory. Restarting the server ends them; resume from History.
- One password, one user. There are no separate accounts.
