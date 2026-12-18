# Browser extension

Manifest V3. Built by `npm run build:extension` into `dist/extension/{chrome,edge,firefox}` and zips.

## Install for development
- Chrome/Edge: open `chrome://extensions` or `edge://extensions`, enable developer mode, "Load unpacked", choose `dist/extension/chrome` (or `edge`).
- Firefox: `about:debugging` → This Firefox → Load Temporary Add-on → pick `manifest.json` in `dist/extension/firefox`. Not tested in a real Firefox here.

## Behaviour
- The vault key lives only in `storage.session` (memory); locking or browser restart clears it.
- Pages never receive stored secrets automatically. A page gets login metadata only; a password is returned after your click, for the top frame whose URL matches the saved login.
- Newly submitted credentials are held in the background as "pending" for 90 s; they are saved only when you press Save.
- No host permissions are requested; it uses `activeTab`, `storage`, `alarms`.
- Sync runs by alarm roughly every minute.

## Before publishing
Change the Firefox `gecko.id` placeholder, add store listing text, and consider a dedicated review.
