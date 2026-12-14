// Electron shell. Runs AgentWatch as a normal Windows/macOS/Linux app that
// lives in the system tray, starts when you sign in, begins watching the
// connected network immediately, and raises a desktop notification when a host
// is moved into the decoy. The dashboard window is just a view onto the
// backend, which keeps running when the window is closed.

const path = require('path');
const { app, BrowserWindow, shell, Menu, Tray, Notification, nativeImage } = require('electron');

// Case files and settings live in the per-user app data folder, never inside
// the install directory (which is read-only).
process.env.AGENTWATCH_DATA = path.join(app.getPath('userData'), 'data');
const backend = require('../server/index');

const ICON = path.join(__dirname, '..', '..', 'build', 'icon.png');
const startHidden = process.argv.includes('--hidden');

let win = null;
let tray = null;
let quitting = false;

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => showWindow());
}

function showWindow() {
  if (!win) createWindow();
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
}

function createWindow() {
  win = new BrowserWindow({
    width: 1320,
    height: 860,
    minWidth: 980,
    minHeight: 620,
    show: !startHidden,
    backgroundColor: '#0a0e14',
    title: 'AgentWatch',
    icon: ICON,
    autoHideMenuBar: true,
    webPreferences: { nodeIntegration: false, contextIsolation: true, sandbox: true },
  });
  win.loadURL(`http://127.0.0.1:${backend.PORT}`);
  win.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });
  // Closing the window hides it; the watching continues from the tray.
  win.on('close', (e) => {
    if (!quitting) { e.preventDefault(); win.hide(); }
  });
  win.on('closed', () => { win = null; });
}

function notify(title, body) {
  if (!backend.settings.get().notify || !Notification.isSupported()) return;
  const n = new Notification({ title, body, icon: ICON });
  n.on('click', showWindow);
  n.show();
}

function applyLoginItem() {
  if (!app.isPackaged) return;
  app.setLoginItemSettings({ openAtLogin: !!backend.settings.get().startAtLogin, args: ['--hidden'] });
}

function createTray() {
  const img = nativeImage.createFromPath(ICON).resize({ width: 16, height: 16 });
  tray = new Tray(img);
  tray.setToolTip('AgentWatch: watching this network');
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Open AgentWatch', click: showWindow },
    { type: 'separator' },
    { label: 'Quit AgentWatch', click: () => { quitting = true; app.quit(); } },
  ]));
  tray.on('click', showWindow);
}

if (app.requestSingleInstanceLock()) {
  app.whenReady().then(() => {
    backend.start();
    Menu.setApplicationMenu(null);
    createTray();
    createWindow();
    applyLoginItem();

    backend.server.on('settings', applyLoginItem);

    backend.engine.on('redirect', ({ session, caseFile }) => {
      notify('AgentWatch: host moved into decoy',
        `${session.srcIp || session.id} matched "${caseFile.matchedProfile.name}". A case file was opened.`);
    });
    backend.server.on('new-device', (d) => {
      notify('AgentWatch: new device on your network', `${d.name || d.ip} (${d.vendor}) just joined and is not on your known list.`);
    });
    backend.engine.on('watchlist', ({ session }) => {
      notify('AgentWatch: host on watchlist', `${session.srcIp || session.id} is behaving like an automated agent.`);
    });
  });

  app.on('before-quit', () => { quitting = true; });
  // Stay alive in the tray when every window is closed.
  app.on('window-all-closed', () => {});
}
