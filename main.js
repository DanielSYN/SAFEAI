'use strict';

// safeAI desktop shell.
// Owns the window, the tray and the app identity, and runs the local server in a private child
// process. The server is still the same safeai.mjs the CLI uses, so sessions, config, boards and
// self-update stay in one place; only the front end changed from "spawn a browser tab" to a real
// window with remembered size, zoom and position.

const { app, BrowserWindow, Menu, Tray, shell, nativeImage, screen, dialog } = require('electron');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const { spawn } = require('node:child_process');

const NAME = 'safeAI';
const HOME = process.env.SAFEAI_HOME ? path.resolve(process.env.SAFEAI_HOME) : path.join(os.homedir(), '.safeai');
const BIN = path.join(HOME, 'bin');
const SERVER = path.join(BIN, 'safeai.mjs');
const PROFILE = path.join(HOME, 'app-profile');
const STATE_FILE = path.join(HOME, 'app-window.json');
const LOG_FILE = path.join(HOME, 'app-host.log');
const OPEN_MARK = '__SAI_WINDOW__ ';
const DEFAULT_SIZE = { width: 1320, height: 840 };

// One-shot commands belong in the terminal, not in a window. This only counts at the front: a prompt
// like "write a report" must not become a CLI run just because it contains a command word. Commands
// that take an operand (a prompt or a key) keep them; the self-contained ones only when nothing else
// was typed.
const CLI_WORDS = new Set(['-p', '--print', '-v', '--version', '-h', '--help', 'login', 'logout', 'update', 'upgrade', 'verify', 'usage', 'report']);
const CLI_TAKES_ARG = new Set(['-p', '--print', 'login']);
// argv is [exe, ...args] once packaged, and [electron, appDir, ...args] in development. Electron's
// own switches are dropped so they never turn into a prompt, and --no-open is implied here.
const SHELL_SWITCHES = /^--(remote-debugging-port|user-data-dir|inspect|enable-logging|no-open)(=|$)/;
// Options that configure the server but still belong in a window. They are forwarded (not stripped
// like the switches above), so they must not turn the launch into a CLI run: `safeAI --port 8080`
// used to print the link and never show a window.
const SERVER_OPTS = /^(?:--(?:auto|yes|model|resume|port)|-[aymr])$/;
const ARGS = [];
for (let i = app.isPackaged ? 1 : 2; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (SHELL_SWITCHES.test(a)) { if (a === '--remote-debugging-port' || a === '--user-data-dir') i++; continue; }
  ARGS.push(a);
}
const cliMode = isCli(ARGS);
function isCli(args) {
  const first = args[0] || '';
  if (/^-/.test(first)) return !SERVER_OPTS.test(first);
  return CLI_WORDS.has(first) && (args.length === 1 || CLI_TAKES_ARG.has(first));
}

// The folder a new chat should start in. Launched from a shell the shim passes the real one;
// a Start-menu or desktop launch gets the home folder instead of C:\Windows\System32.
const startDir = (() => {
  const given = process.env.SAFEAI_CWD;
  if (given && fs.existsSync(given)) return given;
  const cwd = process.cwd();
  if (cwd && fs.existsSync(cwd) && !/[\\/]system32$/i.test(cwd) && !cwd.startsWith(__dirname)) return cwd;
  return os.homedir();
})();

let win = null;
let tray = null;
let child = null;
let quitting = false;
let ready = false;
let restartTimer = null;
let crashes = 0;
let serverStartedAt = 0;
const logRing = [];
let lastServerUrl = '';

function log(line) {
  // The page link carries the access token; the log is a file people paste into issues, so keep the
  // token out of it. The window still gets the full URL from the OPEN_MARK line.
  const text = String(line)
    .replace(/([?&]t=)[\w.-]+/g, '$1<token>')
    .replace(/\s+$/, '');
  if (!text) return;
  logRing.push(text);
  if (logRing.length > 400) logRing.shift();
  try { fs.appendFileSync(LOG_FILE, text + '\n'); } catch {}
}

function readState() {
  try { return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')) || {}; } catch { return {}; }
}
function writeState(patch) {
  try { fs.mkdirSync(HOME, { recursive: true }); fs.writeFileSync(STATE_FILE, JSON.stringify({ ...readState(), ...patch })); } catch {}
}

// Bounds are clamped to the display that holds them, so unplugging a monitor never strands the
// window off-screen (the same failure the browser window had, minus the manual reset).
function savedBounds() {
  const s = readState();
  const b = s.bounds || {};
  if (!Number.isFinite(b.width) || !Number.isFinite(b.height)) return null;
  const area = screen.getDisplayMatching({ x: b.x || 0, y: b.y || 0, width: b.width, height: b.height }).workArea;
  const width = Math.max(720, Math.min(b.width, area.width));
  const height = Math.max(480, Math.min(b.height, area.height));
  const x = Number.isFinite(b.x) ? Math.max(area.x, Math.min(b.x, area.x + area.width - width)) : Math.round(area.x + (area.width - width) / 2);
  const y = Number.isFinite(b.y) ? Math.max(area.y, Math.min(b.y, area.y + area.height - height)) : Math.round(area.y + (area.height - height) / 2);
  return { x, y, width, height };
}

function defaultBounds() {
  const area = screen.getPrimaryDisplay().workArea;
  const width = Math.min(DEFAULT_SIZE.width, area.width);
  const height = Math.min(DEFAULT_SIZE.height, area.height);
  return { x: Math.round(area.x + (area.width - width) / 2), y: Math.round(area.y + (area.height - height) / 2), width, height };
}

// The old browser build kept its profile in ~/.safeai/window. Copy the stored UI prefs once so
// the move does not wipe sidebar widths, drafts and the zoom the person had set.
function migrateProfile() {
  const old = path.join(HOME, 'window');
  const done = path.join(HOME, 'app-profile', '.migrated');
  if (fs.existsSync(done) || !fs.existsSync(old)) return;
  for (const rel of ['Local Storage', 'IndexedDB', path.join('Network', 'Cookies'), 'Cookies', 'Preferences']) {
    try {
      const from = path.join(old, rel);
      if (!fs.existsSync(from)) continue;
      fs.cpSync(from, path.join(PROFILE, rel), { recursive: true, force: true, errorOnExist: false });
    } catch {}
  }
  try { fs.mkdirSync(PROFILE, { recursive: true }); fs.writeFileSync(done, ''); } catch {}
}

function serverVersion(file) {
  try {
    const head = fs.readFileSync(file, 'utf8').slice(0, 4000);
    const m = head.match(/version:\s*'(\d+\.\d+\.\d+)'/);
    return m ? m[1] : '0.0.0';
  } catch { return '0.0.0'; }
}
function newer(a, b) {
  const pa = String(a).split('.').map(Number);
  const pb = String(b).split('.').map(Number);
  for (let i = 0; i < 3; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) > (pb[i] || 0);
  return false;
}

// Seed the server script out of the package, and refresh it when the app itself is newer. Running
// the copy in ~/.safeai/bin keeps in-app self-update working (it overwrites that exact path) and
// means a new server arrives with a new app without needing a second download.
function ensureServer() {
  fs.mkdirSync(BIN, { recursive: true });
  const bundled = path.join(__dirname, 'server', 'safeai.mjs');
  if (!fs.existsSync(bundled)) throw new Error('The packaged copy of safeai.mjs is missing.');
  const stale = !fs.existsSync(SERVER) || newer(serverVersion(bundled), serverVersion(SERVER));
  if (stale) {
    const tmp = SERVER + '.new';
    fs.copyFileSync(bundled, tmp);
    fs.renameSync(tmp, SERVER);
  }
  // The server imports the scope guard, so that module has to ride beside the seeded server or the
  // copy in ~/.safeai/bin throws ERR_MODULE_NOT_FOUND on boot.
  const guardBundled = path.join(__dirname, 'server', 'scope.mjs');
  const guardLive = path.join(BIN, 'scope.mjs');
  if (fs.existsSync(guardBundled) && (stale || !fs.existsSync(guardLive))) {
    fs.copyFileSync(guardBundled, guardLive + '.new');
    fs.renameSync(guardLive + '.new', guardLive);
  }
}

function showWindow(url) {
  if (url) lastServerUrl = url;
  if (win && !win.isDestroyed()) {
    if (url && win.webContents.getURL() !== url) win.loadURL(url).catch(() => {});
    if (win.isMinimized()) win.restore();
    win.show();
    win.focus();
    return;
  }
  if (!lastServerUrl) return;
  createWindow(lastServerUrl);
}

function createWindow(url) {
  const b = savedBounds() || defaultBounds();
  const s = readState();
  win = new BrowserWindow({
    ...b,
    minWidth: 720,
    minHeight: 480,
    show: false,
    title: NAME,
    backgroundColor: '#070b0c',
    autoHideMenuBar: true,
    icon: path.join(__dirname, 'assets', 'icon.png'),
    webPreferences: {
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      spellcheck: true,
      devTools: true,
      backgroundThrottling: false,
    },
  });

  const fail = (detail) => log('load failed: ' + detail);
  win.webContents.on('did-fail-load', (_e, code, desc, validUrl) => {
    if (code === -3) return; // aborted, normal on a redirect race
    fail(`${code} ${desc} ${validUrl}`);
    setTimeout(() => { if (win && !win.isDestroyed()) win.loadURL(lastServerUrl).catch(() => {}); }, 700);
  });
  win.webContents.on('render-process-gone', (_e, d) => {
    log('renderer gone: ' + d.reason);
    if (!quitting) setTimeout(() => { if (win && !win.isDestroyed()) win.reload(); }, 300);
  });
  win.webContents.on('zoom-changed', () => {
    if (win && !win.isDestroyed()) writeState({ zoom: win.webContents.getZoomFactor() });
  });
  // Links never take the window off the local app; everything outside opens in the real browser.
  win.webContents.setWindowOpenHandler(({ url: target }) => {
    if (/^https?:/i.test(target)) shell.openExternal(target);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, target) => {
    const base = lastServerUrl.split('?')[0];
    if (!target.startsWith(base)) { e.preventDefault(); if (/^https?:/i.test(target)) shell.openExternal(target); }
  });

  win.once('ready-to-show', () => {
    // The layout is ~1550x1000 CSS px at 100%, which overflows a normal window, so open slightly
    // zoomed out and keep whatever the person then picks with Ctrl+wheel or the View menu.
    const zoom = Number.isFinite(s.zoom) && s.zoom > 0.3 && s.zoom < 3 ? s.zoom : 0.9;
    win.webContents.setZoomFactor(zoom);
    if (!Number.isFinite(s.zoom)) writeState({ zoom });
    if (readState().maximized) win.maximize();
    if (process.env.SAI_TOPMOST) win.setAlwaysOnTop(true);
    win.show();
    win.focus();
    ready = true;
  });

  win.on('resize', () => { if (win && !win.isMaximized()) writeState({ bounds: win.getBounds() }); });
  win.on('move', () => { if (win && !win.isMaximized()) writeState({ bounds: win.getBounds() }); });
  win.on('maximize', () => writeState({ maximized: true }));
  win.on('unmaximize', () => writeState({ maximized: false }));

  // Closing hides to the tray so the turn keeps running; Quit lives in the tray and on Ctrl+Q.
  // With no tray (it can fail to create, e.g. a bare session) hiding would strand the app with no
  // way back, so the close actually quits then.
  win.on('close', (e) => {
    if (quitting) return;
    if (!tray) { quit(); return; }
    e.preventDefault();
    writeState({ bounds: win.getBounds() });
    win.hide();
    trayHint();
  });
  win.on('closed', () => { win = null; });

  win.loadURL(url).catch((e) => fail(String(e)));
}

let hinted = false;
function trayHint() {
  if (hinted || !tray) return;
  hinted = true;
  try { tray.displayBalloon({ title: NAME, content: 'Still running in the tray. Right-click the icon to quit.' }); } catch {}
}

function buildMenu() {
  const isMac = process.platform === 'darwin';
  const template = [
    ...(isMac ? [{ role: 'appMenu' }] : []),
    {
      label: 'File',
      submenu: [
        { label: 'New chat', accelerator: 'CmdOrCtrl+N', click: () => sendKey('n') },
        { type: 'separator' },
        { label: 'Show window', accelerator: 'CmdOrCtrl+Shift+O', click: () => showWindow() },
        { label: 'Open log', click: openLog },
        ...(isMac ? [{ type: 'separator' }, { role: 'close' }] : []),
        { type: 'separator' },
        { label: 'Quit', accelerator: 'CmdOrCtrl+Q', click: () => quit() },
      ],
    },
    {
      label: 'Edit',
      submenu: [
        { role: 'undo' }, { role: 'redo' }, { type: 'separator' },
        { role: 'cut' }, { role: 'copy' }, { role: 'paste' }, { role: 'selectAll' },
      ],
    },
    {
      label: 'View',
      submenu: [
        { role: 'reload' },
        { role: 'forceReload' },
        { type: 'separator' },
        { role: 'zoomIn' }, { role: 'zoomOut' }, { role: 'resetZoom' },
        { type: 'separator' },
        { role: 'toggleDevTools' },
        { role: 'togglefullscreen' },
      ],
    },
    ...(isMac ? [{ role: 'windowMenu' }] : []),
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// The page listens for its own shortcuts; a synthetic Ctrl+N is enough to reuse them.
function sendKey(key) {
  if (!win || win.isDestroyed()) return;
  win.webContents.sendInputEvent({ type: 'keyDown', keyCode: key, modifiers: ['control'] });
  win.webContents.sendInputEvent({ type: 'keyUp', keyCode: key, modifiers: ['control'] });
}

function openLog() {
  try {
    const text = logRing.join('\n') || 'Nothing logged yet.';
    const f = path.join(os.tmpdir(), 'safeai-host-preview.log');
    fs.writeFileSync(f, text + '\n');
    shell.openPath(f);
  } catch {}
}

function buildTray() {
  try {
    tray = new Tray(nativeImage.createFromPath(path.join(__dirname, 'assets', 'icon.png')).resize({ width: 16, height: 16 }));
    tray.setToolTip(NAME);
    tray.setContextMenu(Menu.buildFromTemplate([
      { label: 'Open safeAI', click: () => showWindow() },
      { label: 'Open log', click: openLog },
      { type: 'separator' },
      { label: 'Quit', click: () => quit() },
    ]));
    tray.on('click', () => showWindow());
    tray.on('double-click', () => showWindow());
  } catch (e) { log('tray failed: ' + e.message); }
}

function startServer() {
  serverStartedAt = Date.now();
  child = spawn(process.execPath, [SERVER, ...ARGS], {
    cwd: startDir,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
    env: {
      ...process.env,
      ELECTRON_RUN_AS_NODE: '1',
      SAI_HOST_STDOUT: '1',
      SAI_WINDOW_PROFILE: PROFILE,
      // The shell's own exe, so the server can hand a full app update back to the installer and
      // relaunch this exact build instead of only swapping the .mjs.
      SAI_APP_EXE: process.execPath,
      // What /update compares against. The shared .mjs can be newer than this shell, and then
      // comparing against the .mjs would leave the window a version behind for good.
      SAI_APP_VERSION: app.getVersion(),
      // Electron's own switches must not leak into node's argv parsing.
      ELECTRON_NO_ATTACH_CONSOLE: '1',
      // Windows' resolver fails under a burst of lookups and reports ENOTFOUND, which reads like the
      // network died; libuv has four threads for that by default. Set here so the server starts with
      // the wider pool instead of re-execing itself once at boot to get it.
      UV_THREADPOOL_SIZE: '16',
    },
  });

  let buf = '';
  const pump = (chunk) => {
    buf += String(chunk);
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      if (line.startsWith(OPEN_MARK)) { showWindow(line.slice(OPEN_MARK.length).trim()); continue; }
      log(line);
      if (!ready && win && !win.isDestroyed() && /Open this link|has stopped|error/i.test(line)) { /* keep */ }
    }
  };
  child.stdout.on('data', pump);
  child.stderr.on('data', pump);

  child.on('error', (e) => failToStart('Could not start the server: ' + e.message));
  child.on('exit', (code) => {
    log(`server exited (${code})`);
    if (quitting) { app.exit(0); return; }
    if (!ready) { failToStart(`The server stopped before the window opened (exit ${code}).`); return; }
    if (restartTimer) return;
    // A server that dies just after starting used to close the whole app, so a one-off crash lost
    // the window and needed a manual relaunch. Now it is brought back with a growing delay; only a
    // run that keeps dying gives up (< 90 s alive counts as a crash, not a normal end).
    const alive = Date.now() - serverStartedAt;
    if (alive > 90000) crashes = 0;
    crashes++;
    if (crashes > 3) {
      restartTimer = setTimeout(() => { restartTimer = null; if (!quitting) failToStart('The server keeps stopping (exit ' + code + ').'); }, 4000);
      return;
    }
    const wait = [0, 1500, 5000, 12000][crashes] || 12000;
    log(`server restart ${crashes} in ${wait} ms`);
    restartTimer = setTimeout(() => {
      restartTimer = null;
      if (quitting) return;
      startServer();
    }, wait);
  });
}

function failToStart(message) {
  const tail = logRing.slice(-18).join('\n') || 'no output';
  const choice = dialog.showMessageBoxSync({
    type: 'error',
    title: NAME + ' did not start',
    message,
    detail: tail + '\n\nLog: ' + LOG_FILE,
    buttons: ['Open log', 'Quit'],
    defaultId: 0,
    cancelId: 1,
  });
  if (choice === 0) openLog();
  quit(1);
}

function quit(code = 0) {
  if (quitting) return;
  quitting = true;
  if (restartTimer) { clearTimeout(restartTimer); restartTimer = null; }
  try { if (win && !win.isDestroyed()) win.destroy(); } catch {}
  try { if (child && !child.killed) child.stdin.end(); } catch {}
  const finish = () => { try { if (child && !child.killed) child.kill(); } catch {} app.exit(code); };
  setTimeout(finish, 2500);
  if (child) child.once('exit', () => setTimeout(() => app.exit(code), 150));
}

if (cliMode) {
  // Terminal mode: hand stdio straight through so -p, login, update and verify print as before.
  app.whenReady().then(() => {
    try {
      fs.mkdirSync(BIN, { recursive: true });
      ensureServer();
    } catch (e) {
      process.stderr.write(`  ${e.message}\n`);
      app.exit(1);
      return;
    }
    const passthrough = ARGS;
    const c = spawn(process.execPath, [SERVER, ...passthrough], {
      cwd: startDir,
      stdio: 'inherit',
      env: { ...process.env, ELECTRON_RUN_AS_NODE: '1', SAI_WINDOW_PROFILE: PROFILE, UV_THREADPOOL_SIZE: '16' },
    });
    c.on('exit', (code) => app.exit(code || 0));
    c.on('error', (e) => { process.stderr.write(`  ${e.message}\n`); app.exit(1); });
  });
} else {
  if (!app.requestSingleInstanceLock()) {
    app.quit();
  } else {
    app.on('second-instance', (_e, argv) => {
      showWindow();
      // A prompt given on the command line while the app is already up used to be thrown away (the
      // second process only focused the window). Rebuild it the same way the first launch does and
      // put it in the composer instead.
      const args = [];
      for (let i = app.isPackaged ? 1 : 2; i < argv.length; i++) {
        const a = argv[i];
        if (SHELL_SWITCHES.test(a)) { if (a === '--remote-debugging-port' || a === '--user-data-dir') i++; continue; }
        args.push(a);
      }
      const text = args.join(' ').trim();
      if (!text || isCli(args) || !win || win.isDestroyed()) return;
      const hand = () => { win.webContents.executeJavaScript(`window.saiPrompt && window.saiPrompt(${JSON.stringify(text)})`).catch(() => {}); };
      if (win.webContents.isLoading()) win.webContents.once('did-finish-load', hand);
      else hand();
    });
    app.setAppUserModelId('com.safeai.app');
    migrateProfile();
    try { fs.mkdirSync(PROFILE, { recursive: true }); app.setPath('userData', PROFILE); } catch {}
    app.commandLine.appendSwitch('user-data-dir', PROFILE);
    log(`--- launch ${new Date().toISOString()} cwd=${process.cwd()} dir=${startDir}`);

    app.whenReady().then(() => {
      buildMenu();
      buildTray();
      if (process.platform === 'darwin' && app.dock) {
        try { app.dock.setIcon(nativeImage.createFromPath(path.join(__dirname, 'assets', 'icon.png'))); } catch {}
      }
      try { ensureServer(); } catch (e) { failToStart(e.message); return; }
      startServer();
    });

    app.on('window-all-closed', () => { if (process.platform !== 'darwin') { /* tray keeps it alive */ } });
    app.on('activate', () => showWindow());
    app.on('before-quit', () => { quitting = true; });
  }
}
