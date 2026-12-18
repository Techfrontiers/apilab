import assert from "node:assert";
import { guardURL, isPrivateIP } from "../src/worker.js";

for (const ip of ["127.0.0.1","10.0.0.5","172.16.1.1","192.168.1.86","169.254.169.254",
  "100.89.106.95","100.106.13.26","0.0.0.0","224.0.0.1","::1","fe80::1","fd00::1"])
  assert.equal(isPrivateIP(ip), true, ip + " must be private");
for (const ip of ["8.8.8.8","1.1.1.1","195.250.124.96","2606:4700:4700::1111"])
  assert.equal(isPrivateIP(ip), false, ip + " must be public");

for (const bad of ["http://localhost:8787/","http://127.0.0.1/admin","https://192.168.1.1/",
  "http://100.89.106.95:8888/","http://metadata.google.internal/","ftp://example.com/",
  "https://user:pass@example.com/","http://intranet/","not a url"])
  assert.equal(guardURL(bad).ok, false, bad + " must be blocked");
for (const good of ["https://tokenlab.cv/agent-manifest.json","https://httpbin.org/post","http://8.8.8.8/"])
  assert.equal(guardURL(good).ok, true, good + " must pass");
console.log("worker SSRF guard tests: all passed");
