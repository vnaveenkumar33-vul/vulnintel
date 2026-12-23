// Uploaded files arrive as raw bytes (application/octet-stream) with the
// name in an X-Filename header. Read in memory only - never written to disk.

import { badRequest } from "./errors.js";

export function fileText(req, zipHint = "Please export it as a text file.") {
  if (!Buffer.isBuffer(req.body) || !req.body.length) throw badRequest("The file was empty.");
  if (req.body.subarray(0, 4).toString("binary") === "PK\u0003\u0004") throw badRequest(`That looks like a ZIP / Excel file. ${zipHint}`);
  return req.body.toString("utf8").replace(/^﻿/, "");
}

export function fileName(req) {
  try {
    return decodeURIComponent(String(req.headers["x-filename"] || "")).replace(/[^\w .()+@-]/g, "_").slice(0, 120);
  } catch {
    return "";
  }
}
