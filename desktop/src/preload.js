/**
 * CyberGuard Desktop — Preload Script
 * Exposes a minimal, safe API to the renderer (Next.js frontend)
 * via contextBridge. No direct Node access leaks to the web page.
 */
const { contextBridge, ipcRenderer } = require('electron')

contextBridge.exposeInMainWorld('cyberguard', {
  // App / platform info
  getPlatform: () => ipcRenderer.invoke('get-platform'),

  // API URL configuration (for connecting desktop app to self-hosted backend)
  getApiUrl: () => ipcRenderer.invoke('get-api-url'),
  setApiUrl: (url) => ipcRenderer.invoke('set-api-url', url),

  // Open links in system browser instead of inside the app
  openExternal: (url) => ipcRenderer.invoke('open-external', url),

  // Native save dialog (used for exporting PDF reports)
  showSaveDialog: (opts) => ipcRenderer.invoke('show-save-dialog', opts),

  // Native OS notifications (e.g. "Scan complete — Grade F")
  notify: (title, body) => ipcRenderer.invoke('notify', { title, body }),

  // Auto-update event listener
  onUpdateAvailable: (callback) => {
    ipcRenderer.on('update-available', () => callback())
  },

  // Indicates the frontend is running inside the desktop shell
  isDesktopApp: true,
  appVersion: process.env.npm_package_version || '2.0.0',
})
