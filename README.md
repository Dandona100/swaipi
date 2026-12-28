<img src="docs/icon.png" width="120" alt="Swaipi">

# Swaipi

**All the leading AI models in one place.** [עברית](README.he.md)

Swaipi is a private site for the AI coding sessions that run on your own computers: Claude Code, Codex and Grok Build. You host it.
There is no central service and nothing to sign up for.

![A session waiting for approval](docs/chat.png)

- **All sessions, all computers, one list.** Who is working, who is done, who waits for you. Chat, full terminal, approvals.
- **Split a task.** One model plans, another looks for risks, and you get one answer, with a list of where they disagreed.
- **Code Review.** Codex checks what Claude wrote; one click sends the findings back to be fixed.
- **Running agents.** Every subagent on every computer: who started it, which model, for how long.
- **Plain chat** with a subscription or with your API key, switching models in the middle of a conversation.
- **Add a computer with one command.** Names and settings are shared by all of them.
- **An app.** Install it from the browser: its own window and icon, and a layout for phones.
- Hebrew, English and French, right-to-left included.

| | |
|---|---|
| ![Split task](docs/split.png) | ![Terminal](docs/terminal.png) |

## Install
You need a Linux computer that stays on, with Python 3.12+, tmux and [Tailscale](https://tailscale.com) (HTTPS certificates enabled),
and Claude Code on each computer that runs sessions.

```
sudo tailscale set --operator=$USER      # once: lets Swaipi fetch its certificate without root
git clone https://github.com/Dandona100/swaipi && cd swaipi && ./install.sh
```

Open the address it prints and create your account: email and password. The first account owns the server, so do it right away. Phones connect by
scanning a code: **Settings > Connect a phone**. To sign in with Google, add your own Google client under **Settings > Google**.
Everyone runs their own server with their own accounts; nothing passes through us.
Other computers (Linux, Mac) join from the site: **Connections > Add computer**. To update: `git pull && ./install.sh`.

Swaipi sees sessions that run inside tmux and have a name (`claude --name work`). Sessions opened from the site are set up that way.
A session named `manager` is protected: it cannot be closed or restarted from the site.

## Security
A person who gets into the site can do anything your sessions can do on your computers. So:
- It listens only on the Tailscale address, never on the internet. Each request is checked with `tailscale whois`: only devices of your own Tailscale user are let in.
- There is one account per server: email and password (scrypt, limited tries), or your own Google client. The phone app then signs in with a key in the
  phone's secure chip and Face ID. A forgotten password is replaced with a one-time code from the server.
- Session text is never treated as HTML (Content Security Policy with Trusted Types). Messages and keys are not logged.
- Helpers in split tasks and reviews cannot change files. Codex gets text only; files and lines that look like secrets are held back.
  That check is a pattern match and can miss some.
- API keys stay in one file on the server, readable by your user only.

Do not put it behind a public proxy or Tailscale Funnel.

## Accounts and providers
You sign in to each tool in the provider's own way, on your own computer. Swaipi does not collect, share or pool accounts and does not
switch accounts to get past a limit. The provider's terms apply to you. API use is billed by the provider.

Swaipi runs Claude Code, Codex and Grok Build. It is an independent project, not made or endorsed by Anthropic, OpenAI or xAI.

## How it is built
`server.py` serves the page and checks who enters. `agent.py` runs on each computer, reads the sessions and drives tmux; it opens no
port. `static/` is plain JavaScript without a build step. `python3 check.py` finds texts that lack a translation.

## License
[PolyForm Noncommercial 1.0.0](LICENSE.md): free to use, change and share for any noncommercial purpose, and for the charities, schools,
public research and government bodies the license lists. Commercial use is not permitted.
The source is public, but because of this limit it is not "open source" in the
usual sense of the term.
