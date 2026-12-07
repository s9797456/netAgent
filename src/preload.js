"use strict";
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("net", {
  getState: function () { return ipcRenderer.invoke("state:get"); },
  collectNow: function () { return ipcRenderer.invoke("collect:now"); },
  getSettings: function () { return ipcRenderer.invoke("settings:get"); },
  setSettings: function (patch) { return ipcRenderer.invoke("settings:set", patch); },
  exportCsv: function () { return ipcRenderer.invoke("export:csv"); },
  exportDiagnosis: function (redact) { return ipcRenderer.invoke("export:diagnosis", redact); },
  copyDiagnosis: function (redact) { return ipcRenderer.invoke("diagnosis:copy", redact); },
  runTrace: function (target) { return ipcRenderer.invoke("trace:run", target); },
  exportMd: function () { return ipcRenderer.invoke("export:md"); },
  openExports: function () { return ipcRenderer.invoke("open:exports"); },
  llmDetect: function (baseUrl) { return ipcRenderer.invoke("llm:detect", baseUrl); },
  llmAnalyze: function (opts) { return ipcRenderer.invoke("llm:analyze", opts); },
  onBoot: function (cb) {
    const h = function (_e, data) { cb(data); };
    ipcRenderer.on("boot", h);
    return function () { ipcRenderer.removeListener("boot", h); };
  },
  onState: function (cb) {
    const h = function (_e, data) { cb(data); };
    ipcRenderer.on("state", h);
    return function () { ipcRenderer.removeListener("state", h); };
  }
});
