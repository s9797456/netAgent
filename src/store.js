"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { DEFAULTS } = require("./analyzer");

const MAX_ROUNDS = 1000;

class Store {
  constructor(dir) {
    this.dir = dir;
    this.file = path.join(dir, "state.json");
    this.exportDir = path.join(dir, "exports");
    this.data = { version: 1, settings: {}, rounds: [], incidents: [] };
    this._load();
  }
  _load() {
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, "utf8"));
      if (raw && Array.isArray(raw.rounds)) this.data = Object.assign(this.data, raw);
    } catch (e) {}
    this.data.settings = Object.assign({}, DEFAULTS, this.data.settings || {});
    this.data.settings.thresholds = Object.assign({}, DEFAULTS.thresholds, (this.data.settings || {}).thresholds || {});
    if (!Array.isArray(this.data.incidents)) this.data.incidents = [];
  }
  save() {
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      fs.mkdirSync(this.exportDir, { recursive: true });
      const tmp = this.file + ".tmp";
      fs.writeFileSync(tmp, JSON.stringify(this.data));
      fs.renameSync(tmp, this.file);
    } catch (e) { console.error("store save failed", e); }
  }
  settings() { return this.data.settings; }
  setSettings(patch) {
    this.data.settings = Object.assign({}, this.data.settings, patch || {});
    this.data.settings.thresholds = Object.assign({}, DEFAULTS.thresholds, this.data.settings.thresholds || {});
    this.save();
    return this.data.settings;
  }
  rounds() { return this.data.rounds; }
  pushRound(sample) {
    this.data.rounds.push(sample);
    if (this.data.rounds.length > MAX_ROUNDS) this.data.rounds = this.data.rounds.slice(-MAX_ROUNDS);
    this.save();
  }
  addIncident(inc) {
    this.data.incidents.unshift(inc);
    if (this.data.incidents.length > 50) this.data.incidents = this.data.incidents.slice(0, 50);
    this.save();
  }
  lastIncident() { return this.data.incidents[0] || null; }
}

module.exports = Store;
