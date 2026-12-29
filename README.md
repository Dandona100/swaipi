<img src="docs/icon.png" width="120" alt="Swaipi">

# Swaipi

**All the leading AI models in one place.** [עברית](README.he.md)

A private site and iPhone app for the Claude Code, Codex and Grok Build sessions on your computers.

![A session waiting for approval](docs/chat.png)

- **All sessions in one list.** Those that wait for you come first, the rest by project, and one session can hold others under it.
- **Split a task.** One model plans, another looks for risks, and you get one answer and a list of what they disagreed on.
- **Code Review.** Codex checks what Claude wrote, and one click sends the findings back to be fixed.
- **Running agents.** Which model, on which computer, for how long.
- **Chat** through a subscription or an API key, switching models mid-conversation.
- **Your Claude app chats:** import the data export file, search it, and go on from any chat.
- **Usage** of each session: tokens by model and by day.
- **On the iPhone:** Siri, a widget, dictation that detects the language, and approving from the notification.

| | |
|---|---|
| ![Split task](docs/split.png) | ![Terminal](docs/terminal.png) |

## Install

Linux with Python 3.12+, tmux and [Tailscale](https://tailscale.com) (HTTPS certificates enabled). Claude Code on each computer that runs sessions.

```
sudo tailscale set --operator=$USER
git clone https://github.com/Dandona100/swaipi && cd swaipi && ./install.sh
```

1. Open the address it prints. You get in without a password.
2. Set an email and a password. Until then, every device of yours on Tailscale gets in without one.
3. **Phone:** Settings > Connect a phone.
4. **More computers:** Connections > Add computer.

- **Google sign-in:** add your own Google client under Settings > Google.
- **Forgot the password:** `~/.local/share/swaipi/venv/bin/python ~/.local/share/swaipi/server.py code`
- **Update:** `git pull && ./install.sh`

Swaipi shows sessions that run in tmux and have a name: `claude --name work`. A session named `manager` cannot be closed or restarted from the site.

## Security

Whoever gets in can do anything your sessions can.

- Only devices of your own Tailscale user can reach it. Do not put it behind a public proxy or Tailscale Funnel.
- The phone signs in with Face ID and a key that never leaves its secure chip.
- Siri, the widget and notification buttons use a second key, which can only read, answer, write, stop and chat.
- Helpers in split tasks and reviews cannot change files. What looks like a secret is held back from Codex, but the check can miss.
- API keys are kept in a file on the server that only your user can read.

## Accounts

You sign in to each tool on your own computer, under its provider's terms. Swaipi does not share accounts and does not switch them to get past a limit.

Swaipi is an independent project, not made or endorsed by Anthropic, OpenAI or xAI.

## Code

- `server.py`: the site and sign-in.
- `agent.py`: runs on each computer, reads the sessions and drives tmux. Opens no port.
- `static/`: JavaScript without a build step.
- `check.py`: finds missing translations.

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md): use, change and share for any noncommercial purpose. Commercial use is prohibited.
