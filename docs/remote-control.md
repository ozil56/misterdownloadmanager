# Control MDM from your phone

Add a download from your phone, or from another computer at home, and watch it run on the
computer where MDM is: paste a link or a magnet link, send a `.torrent` file, see the list with
its progress, and pause, start or remove downloads. Your phone opens a small page that MDM
itself serves; nothing is installed on the phone, and no outside service is involved.

This fork serves the web remote in [headless server mode](server.md).
Open the desktop **Cooperation** tab for [LAN download cooperation](options.md#cooperation).

## Pair your phone

1. On the server, read the startup log for the web address and initial pairing code.
   To issue another code, run `misterdownloadmanager-cli pair` on the server.
2. On the phone, open the address or scan the QR code. The browser may ask you to
   verify the certificate. Its fingerprint is in the server log.
3. Enter the code, give the phone a name and tap **Pair**. A code expires after
   ten minutes, five incorrect attempts, or one successful pairing.

![The page on a phone](images/remote-phone.webp)

## What the page does

- **Add**: a download's address or a magnet link, or a `.torrent` file from the phone. Pick a
  **Category** (or let the file's type pick it), and **When**: **Start now**, or wait in a queue.
  A torrent is added with all its files, once MDM has read them (a magnet link can take a moment).
- **The list**: every download with its progress, speed and size, with **All**, **Unfinished**
  and **Finished**. **Pause** and **Start** each one; **×** removes it from the list, and with
  **Delete the file too**, deletes its file from the computer.
- **The queues**: start and stop each one.
- The bar at the top shows the total speed and the free space where your downloads go.

Downloads added from the phone are like the ones you add on the computer: they go into the
category's folder, follow the queues, the Scheduler and the speed limits, and go through the
network adapter you chose in **Options → Proxy / Socks** (and stop when it disconnects). The
page shows the language your phone uses when MDM has it, and follows its light or dark mode.

## Server settings

Use **⋮ → Forget this device** on the phone to revoke its access. The server's
listen address, port and web access settings are described in [Running MDM on a server](server.md).

## Security

- **Paired devices only**: every request but pairing needs the token the device got when it
  paired. A pairing code works once, for ten minutes, with five tries, and tries are slowed down.
  The settings keep a fingerprint of each token, not the token.
- **Your local network only**: MDM listens on the computer's private addresses, one by one, never
  on every address at once.
- **Encrypted**: HTTPS, with a certificate made on your computer and kept; its fingerprint is in
  the server log, to compare with the one the phone's browser shows.
- **Web pages can't use it**: requests must name MDM's own address, come from its own page, and
  carry the token; MDM's page can't be shown inside another site.
- **Only downloads**: a paired device lists, adds, pauses, starts and removes downloads, and
  starts and stops queues. It can't change settings, open windows on the computer, or see
  folders (the list it gets has no paths).

Found a problem? Please report it privately, as [SECURITY.md](../SECURITY.md) says.
