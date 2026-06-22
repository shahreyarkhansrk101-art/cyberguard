/**
 * CyberGuard Desktop — Electron Main Process
 * Embeds the Next.js frontend in a native window.
 * Handles: auto-update, system tray, IPC, offline mode.
 */
'use strict'

const { app, BrowserWindow, Menu, Tray, ipcMain,
        shell, dialog, nativeImage, Notification } = require('electron')
const { autoUpdater } = require('electron-updater')
const Store  = require('electron-store')
const path   = require('path')
const os     = require('os')

const store = new Store({
  defaults: {
    apiUrl:       'http://localhost:8000',
    windowBounds: { width: 1280, height: 800 },
    theme:        'dark',
    autoUpdate:   true,
  }
})

const isDev = process.argv.includes('--dev')
let mainWindow, tray, splashWindow

// ── App config ────────────────────────────────────────────────────────────────
app.setName('CyberGuard')
if (process.platform === 'linux') app.commandLine.appendSwitch('no-sandbox')

// ── Splash screen ─────────────────────────────────────────────────────────────
function createSplash() {
  splashWindow = new BrowserWindow({
    width: 400, height: 300,
    frame: false, transparent: true, alwaysOnTop: true,
    webPreferences: { contextIsolation: true }
  })
  splashWindow.loadURL(`data:text/html,
    <html><body style="margin:0;background:#07090f;display:flex;flex-direction:column;
      align-items:center;justify-content:center;height:300px;font-family:system-ui;color:#e2e8f0">
      <div style="font-size:48px;margin-bottom:12px">🛡️</div>
      <div style="font-size:20px;font-weight:900;background:linear-gradient(90deg,#00d4ff,#7c3aed);
        -webkit-background-clip:text;-webkit-text-fill-color:transparent">CyberGuard</div>
      <div style="font-size:12px;color:#718096;margin-top:6px">Enterprise Security Platform</div>
      <div style="margin-top:24px;width:200px;height:2px;background:#1e2a3a;border-radius:1px;overflow:hidden">
        <div id="bar" style="width:0%;height:100%;background:#00d4ff;transition:width 0.1s;border-radius:1px"></div>
      </div>
      <script>let p=0;const iv=setInterval(()=>{p=Math.min(p+2,95);document.getElementById('bar').style.width=p+'%';},50)</script>
    </body></html>`)
}

// ── Main window ───────────────────────────────────────────────────────────────
function createMainWindow() {
  const { width, height } = store.get('windowBounds')
  mainWindow = new BrowserWindow({
    width, height,
    minWidth:  1024,
    minHeight: 680,
    show:      false,
    frame:     true,
    titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : 'default',
    backgroundColor: '#07090f',
    icon: path.join(__dirname, '..', 'resources', 'icon.png'),
    webPreferences: {
      nodeIntegration:     false,
      contextIsolation:    true,
      preload:             path.join(__dirname, 'preload.js'),
      webSecurity:         !isDev,
    }
  })

  const apiUrl   = store.get('apiUrl')
  const frontUrl = isDev ? 'http://localhost:3000' : apiUrl.replace(':8000', ':3000')
  mainWindow.loadURL(frontUrl)

  mainWindow.once('ready-to-show', () => {
    if (splashWindow && !splashWindow.isDestroyed()) splashWindow.close()
    mainWindow.show()
    if (isDev) mainWindow.webContents.openDevTools()
  })

  // Save window size on close
  mainWindow.on('close', () => {
    const b = mainWindow.getBounds()
    store.set('windowBounds', { width: b.width, height: b.height })
  })

  mainWindow.on('closed', () => { mainWindow = null })

  // Handle external links in browser
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url)
    return { action: 'deny' }
  })

  buildMenu()
}

// ── Menu ──────────────────────────────────────────────────────────────────────
function buildMenu() {
  const template = [
    ...(process.platform === 'darwin' ? [{ label: app.name, submenu: [
      { role: 'about' }, { type: 'separator' }, { role: 'quit' }
    ]}] : []),
    { label: 'File', submenu: [
      { label: 'New Scan',     accelerator: 'CmdOrCtrl+N', click: () => mainWindow?.webContents.executeJavaScript("window.location='/scans/new'") },
      { label: 'Settings',    accelerator: 'CmdOrCtrl+,', click: () => mainWindow?.webContents.executeJavaScript("window.location='/settings'") },
      { type: 'separator' },
      { role: 'quit' },
    ]},
    { label: 'View', submenu: [
      { role: 'reload' }, { role: 'forceReload' },
      { type: 'separator' },
      { role: 'resetZoom' }, { role: 'zoomIn' }, { role: 'zoomOut' },
      { type: 'separator' }, { role: 'togglefullscreen' },
      ...(isDev ? [{ type: 'separator' }, { role: 'toggleDevTools' }] : []),
    ]},
    { label: 'Navigate', submenu: [
      { label: 'Dashboard',       click: () => mainWindow?.loadURL(getUrl('/dashboard')) },
      { label: 'Scans',           click: () => mainWindow?.loadURL(getUrl('/scans')) },
      { label: 'Vulnerabilities', click: () => mainWindow?.loadURL(getUrl('/vulnerabilities')) },
      { label: 'Assets',          click: () => mainWindow?.loadURL(getUrl('/assets')) },
      { label: 'Reports',         click: () => mainWindow?.loadURL(getUrl('/reports')) },
      { label: 'Threat Intel',    click: () => mainWindow?.loadURL(getUrl('/intel')) },
    ]},
    { label: 'Help', submenu: [
      { label: 'Documentation', click: () => shell.openExternal('https://docs.cyberguard.io') },
      { label: 'OWASP Top 10',  click: () => shell.openExternal('https://owasp.org/www-project-top-ten/') },
      { type: 'separator' },
      { label: 'Check for Updates', click: () => autoUpdater.checkForUpdatesAndNotify() },
      { label: `Version ${app.getVersion()}`, enabled: false },
    ]},
  ]
  Menu.setApplicationMenu(Menu.buildFromTemplate(template))
}

function getUrl(path) {
  const apiUrl = store.get('apiUrl')
  if (isDev) return `http://localhost:3000${path}`
  // In production, the frontend is normally reachable by swapping the API
  // port (8000) for the frontend port (3000) on the same host. If apiUrl was
  // customized (custom domain, reverse proxy, no literal ":8000") that
  // substitution can't work, so fall back to the documented default rather
  // than silently loading the API's JSON responses in the window.
  return apiUrl.includes(':8000')
    ? apiUrl.replace(':8000', ':3000') + path
    : `http://localhost:3000${path}`
}

// ── System tray ───────────────────────────────────────────────────────────────
function createTray() {
  const iconPath = path.join(__dirname, '..', 'resources', 'tray-icon.png')
  try {
    tray = new Tray(nativeImage.createFromPath(iconPath))
  } catch {
    tray = new Tray(nativeImage.createEmpty())
  }
  tray.setToolTip('CyberGuard Security Platform')
  const menu = Menu.buildFromTemplate([
    { label: 'Open CyberGuard',  click: () => { mainWindow?.show(); mainWindow?.focus() } },
    { label: 'New Scan',         click: () => { mainWindow?.show(); mainWindow?.webContents.executeJavaScript("window.location='/scans/new'") } },
    { type: 'separator' },
    { label: 'Quit',             click: () => app.quit() },
  ])
  tray.setContextMenu(menu)
  tray.on('double-click', () => { mainWindow?.show(); mainWindow?.focus() })
}

// ── IPC handlers ──────────────────────────────────────────────────────────────
ipcMain.handle('get-api-url', () => store.get('apiUrl'))
ipcMain.handle('set-api-url', (_e, url) => { store.set('apiUrl', url); return true })
ipcMain.handle('get-platform', () => ({ platform: os.platform(), arch: os.arch(), version: app.getVersion() }))
ipcMain.handle('open-external', (_e, url) => shell.openExternal(url))
ipcMain.handle('show-save-dialog', async (_e, opts) => {
  const result = await dialog.showSaveDialog(mainWindow, opts)
  return result
})
ipcMain.handle('notify', (_e, { title, body }) => {
  if (Notification.isSupported()) new Notification({ title, body }).show()
})

// ── Auto updater ──────────────────────────────────────────────────────────────
function setupAutoUpdater() {
  if (isDev || !store.get('autoUpdate')) return
  autoUpdater.checkForUpdatesAndNotify()
  autoUpdater.on('update-available', () => {
    mainWindow?.webContents.send('update-available')
  })
  autoUpdater.on('update-downloaded', () => {
    dialog.showMessageBox(mainWindow, {
      type: 'info', title: 'Update Ready',
      message: 'A new version of CyberGuard has been downloaded. Restart to apply the update?',
      buttons: ['Restart Now', 'Later'],
    }).then(({ response }) => {
      if (response === 0) autoUpdater.quitAndInstall()
    })
  })
}

// ── App lifecycle ─────────────────────────────────────────────────────────────
app.whenReady().then(() => {
  createSplash()
  setTimeout(() => {
    createMainWindow()
    createTray()
    setupAutoUpdater()
  }, 1500)
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) createMainWindow()
  else mainWindow?.show()
})

app.on('before-quit', () => {
  if (tray) { tray.destroy(); tray = null }
})
