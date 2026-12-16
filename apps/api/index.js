"use strict";

const express = require("express");

let modulePromise = null;

function loadApiModule() {
  if (!modulePromise) {
    modulePromise = import("./dist/app.mjs").catch((err) => {
      modulePromise = null;
      throw err;
    });
  }
  return modulePromise;
}

const app = express();

app.use((req, res, next) => {
  loadApiModule()
    .then((mod) => mod.default(req, res, next))
    .catch(next);
});

if (require.main === module) {
  loadApiModule()
    .then((mod) => mod.startLocalServer())
    .catch((err) => {
      console.error("Failed to start Nightlamp v2 API:", err);
      process.exit(1);
    });
}

module.exports = app;
