// ================= 常量 =================
const MAX_BUCKET_BYTES = 10 * 1024 * 1024 * 1024;
const PART_SIZE = 8 * 1024 * 1024;
const COPY_LIMIT = 100 * 1024 * 1024;

// ================= SigV4 手写签名 =================
function enc(s) {
  return encodeURIComponent(s).replace(/[!'()*]/g, c => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}
async function sha256Hex(data) {
  const buf = await crypto.subtle.digest("SHA-256", typeof data === "string" ? new TextEncoder().encode(data) : data);
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}
async function hmacRaw(keyBytes, msg) {
  const k = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, typeof msg === "string" ? new TextEncoder().encode(msg) : msg));
}
async function sigv4Sign(opts) {
  const { method, url, headers = {}, body = "", accessKey, secretKey, region, service = "s3", signQuery = false, expires = 300 } = opts;
  const u = new URL(url);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = await sha256Hex(typeof body === "string" ? body : "");

  const canonicalUri = u.pathname;
  const qmap = [];
  for (const [k, v] of u.searchParams.entries()) qmap.push([k, v]);
  if (signQuery) {
    qmap.push(["X-Amz-Algorithm", "AWS4-HMAC-SHA256"]);
    qmap.push(["X-Amz-Credential", `${accessKey}/${dateStamp}/${region}/${service}/aws4_request`]);
    qmap.push(["X-Amz-Date", amzDate]);
    qmap.push(["X-Amz-Expires", String(expires)]);
    qmap.push(["X-Amz-SignedHeaders", "host"]);
  }
  qmap.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
  const canonicalQuery = qmap.map(([k, v]) => v === "" ? enc(k) : `${enc(k)}=${enc(v)}`).join("&");

  const h = {};
  for (const [k, v] of Object.entries(headers)) h[k.toLowerCase()] = String(v).trim();
  h["host"] = u.host;
  if (!signQuery) {
    h["x-amz-date"] = amzDate;
    h["x-amz-content-sha256"] = payloadHash;
  }
  const sortedH = Object.keys(h).sort();
  const canonicalHeaders = sortedH.map(k => `${k}:${h[k]}\n`).join("");
  const signedHeaders = sortedH.join(";");

  const canonicalRequest = [
    method.toUpperCase(), canonicalUri, canonicalQuery,
    canonicalHeaders, signedHeaders, payloadHash
  ].join("\n");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256", amzDate, credentialScope,
    await sha256Hex(canonicalRequest)
  ].join("\n");

  const kDate = await hmacRaw(new TextEncoder().encode("AWS4" + secretKey), dateStamp);
  const kRegion = await hmacRaw(kDate, region);
  const kService = await hmacRaw(kRegion, service);
  const kSigning = await hmacRaw(kService, "aws4_request");
  const sigBytes = await hmacRaw(kSigning, stringToSign);
  const signature = [...sigBytes].map(b => b.toString(16).padStart(2, "0")).join("");

  if (signQuery) {
    const finalQuery = canonicalQuery + `&X-Amz-Signature=${signature}`;
    return { url: `${u.origin}${canonicalUri}?${finalQuery}`, headers: {} };
  }
  const auth = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  const outH = { ...headers, Authorization: auth, "x-amz-date": amzDate, "x-amz-content-sha256": payloadHash };
  return { url, headers: outH };
}

// ================= 桶配置 =================
function getBuckets(env) {
  const list = [];
  for (let i = 0; i < 3; i++) {
    const endpoint = env[`U3_ENDPOINT_${i}`];
    const bucket = env[`U3_BUCKET_${i}`];
    const ak = env[`U3_ACCESS_KEY_${i}`];
    const sk = env[`U3_SECRET_KEY_${i}`];
    if (!endpoint || !bucket || !ak || !sk) continue;
    list.push({
      id: `u3-${i}`, index: i,
      endpoint: endpoint.replace(/\/$/, ""),
      bucket, accessKeyId: ak, secretAccessKey: sk,
      region: env[`U3_REGION_${i}`] || "cn-bj",
    });
  }
  return list;
}
function objectUrl(b, key) {
  return `${b.endpoint}/${b.bucket}/${key.split("/").map(encodeURIComponent).join("/")}`;
}
function buildQueryString(query) {
  const parts = [];
  for (const [k, v] of Object.entries(query)) {
    parts.push(v === "" ? encodeURIComponent(k) : `${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
  }
  return parts.length ? "?" + parts.join("&") : "";
}
async function s3Fetch(b, method, key, opts = {}) {
  let url = objectUrl(b, key);
  if (opts.query) url += buildQueryString(opts.query);
  const signed = await sigv4Sign({
    method, url, headers: opts.headers || {}, body: opts.body || "",
    accessKey: b.accessKeyId, secretKey: b.secretAccessKey,
    region: b.region, service: "s3", signQuery: false,
  });
  return fetch(signed.url, { method, headers: signed.headers, body: opts.body });
}
async function s3Presign(b, method, key, query = {}, expires = 300) {
  let url = objectUrl(b, key);
  if (Object.keys(query).length) url += buildQueryString(query);
  const signed = await sigv4Sign({
    method, url, accessKey: b.accessKeyId, secretKey: b.secretAccessKey,
    region: b.region, service: "s3", signQuery: true, expires,
  });
  return signed.url;
}

// ================= KV 元数据 =================
async function loadMeta(kv) {
  const raw = await kv.get("buckets_meta");
  return raw ? JSON.parse(raw) : {};
}
async function saveMeta(kv, meta) {
  await kv.put("buckets_meta", JSON.stringify(meta));
}
async function ensureMeta(kv, buckets) {
  const meta = await loadMeta(kv);
  let dirty = false;
  for (const b of buckets) {
    if (!meta[b.id]) { meta[b.id] = { displayName: b.bucket, usedBytes: 0 }; dirty = true; }
  }
  if (dirty) await saveMeta(kv, meta);
  return meta;
}
async function loadSettings(kv) {
  const raw = await kv.get("settings");
  return raw ? JSON.parse(raw) : { proxyDownload: false };
}
async function saveSettings(kv, s) {
  await kv.put("settings", JSON.stringify(s));
}

// ================= 鉴权 =================
async function getHmacKey(env) {
  return crypto.subtle.importKey(
    "raw", new TextEncoder().encode(env.ADMIN_PASS),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]
  );
}
async function makeToken(user, env) {
  const key = await getHmacKey(env);
  const payload = btoa(JSON.stringify({ u: user, exp: Date.now() + 86400_000 }));
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const sig = btoa(String.fromCharCode(...new Uint8Array(sigBuf)));
  return payload + "." + sig;
}
async function verifyToken(req, env) {
  const cookie = req.headers.get("Cookie") || "";
  const m = cookie.match(/auth=([^;]+)/);
  if (!m) return false;
  const [payload, sig] = m[1].split(".");
  if (!payload || !sig) return false;
  try {
    const key = await getHmacKey(env);
    const sigBytes = Uint8Array.from(atob(sig), c => c.charCodeAt(0));
    const valid = await crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(payload));
    if (!valid) return false;
    const obj = JSON.parse(atob(payload));
    return obj.exp > Date.now();
  } catch { return false; }
}

// ================= 选桶 =================
async function selectBucket(env, size) {
  if (size > MAX_BUCKET_BYTES) return { error: "单文件超过 10 GB，已拒绝" };
  const buckets = getBuckets(env);
  const meta = await ensureMeta(env.META, buckets);
  const candidates = buckets
    .map(b => ({ ...b, remaining: MAX_BUCKET_BYTES - (meta[b.id]?.usedBytes || 0) }))
    .filter(c => c.remaining >= size)
    .sort((a, b) => b.remaining - a.remaining);
  if (!candidates.length) return { error: "所有桶剩余空间均不足" };
  return { bucket: candidates[0], meta };
}

// ================= 分片上传 =================
async function createMultipart(env, bucket, key, size) {
  const res = await s3Fetch(bucket, "POST", key, { query: { uploads: "" } });
  if (!res.ok) throw new Error(`CreateMultipartUpload ${res.status}`);
  const xml = await res.text();
  const uploadId = xml.match(/<UploadId>(.*?)<\/UploadId>/)?.[1];
  if (!uploadId) throw new Error("no UploadId");
  await env.META.put(`upload:${uploadId}`, JSON.stringify({ bucketId: bucket.id, key, uploadId, size }), { expirationTtl: 3600 });
  return { uploadId, partSize: PART_SIZE };
}
async function presignPart(env, uploadId, partNumber) {
  const session = JSON.parse(await env.META.get(`upload:${uploadId}`));
  const bucket = getBuckets(env).find(b => b.id === session.bucketId);
  const url = await s3Presign(bucket, "PUT", session.key, {
    partNumber: String(partNumber), uploadId: session.uploadId,
  }, 600);
  return { url };
}
async function completeMultipart(env, uploadId, parts) {
  const session = JSON.parse(await env.META.get(`upload:${uploadId}`));
  const bucket = getBuckets(env).find(b => b.id === session.bucketId);
  const sorted = [...parts].sort((a, b) => a.partNumber - b.partNumber);
  const xml = `<CompleteMultipartUpload>${sorted
    .map(p => `<Part><PartNumber>${p.partNumber}</PartNumber><ETag>${p.etag}</ETag></Part>`)
    .join("")}</CompleteMultipartUpload>`;
  const res = await s3Fetch(bucket, "POST", session.key, {
    query: { uploadId: session.uploadId },
    headers: { "Content-Type": "application/xml" },
    body: xml,
  });
  if (!res.ok) throw new Error(`CompleteMultipartUpload ${res.status}`);
  const meta = await loadMeta(env.META);
  meta[session.bucketId].usedBytes = (meta[session.bucketId].usedBytes || 0) + session.size;
  await saveMeta(env.META, meta);
  await env.META.delete(`upload:${uploadId}`);
}

// ================= 列表 / 删除 / 移动 =================
function xmlEscape(s) {
  return s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" }[c]));
}
async function listObjects(env, bucketId, prefix = "", delimiter = "") {
  const bucket = getBuckets(env).find(b => b.id === bucketId);
  const all = [];
  let token = null;
  do {
    const q = { "list-type": "2", prefix, "max-keys": "1000" };
    if (delimiter) q.delimiter = delimiter;
    if (token) q["continuation-token"] = token;
    const res = await s3Fetch(bucket, "GET", "", { query: q });
    if (!res.ok) throw new Error(`ListObjects ${res.status}`);
    const xml = await res.text();
    const keys = [...xml.matchAll(/<Key>([\s\S]*?)<\/Key>/g)].map(m => m[1]);
    const sizes = [...xml.matchAll(/<Size>(\d+)<\/Size>/g)].map(m => parseInt(m[1]));
    const prefixes = [...xml.matchAll(/<CommonPrefixes>[\s\S]*?<Prefix>([\s\S]*?)<\/Prefix>[\s\S]*?<\/CommonPrefixes>/g)].map(m => m[1]);
    all.push(...keys.map((k, i) => ({ key: k, size: sizes[i] || 0, isFolder: false })));
    all.push(...prefixes.map(p => ({ key: p, size: 0, isFolder: true })));
    const trunc = /<IsTruncated>true<\/IsTruncated>/.test(xml);
    const nextToken = xml.match(/<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/)?.[1];
    token = trunc ? nextToken : null;
  } while (token);
  return all;
}
async function deleteObject(env, bucketId, key) {
  const bucket = getBuckets(env).find(b => b.id === bucketId);
  const head = await s3Fetch(bucket, "HEAD", key);
  const size = parseInt(head.headers.get("Content-Length") || "0");
  const del = await s3Fetch(bucket, "DELETE", key);
  if (!del.ok && del.status !== 404) throw new Error(`DeleteObject ${del.status}`);
  if (size > 0) {
    const meta = await loadMeta(env.META);
    if (meta[bucketId]) {
      meta[bucketId].usedBytes = Math.max(0, (meta[bucketId].usedBytes || 0) - size);
      await saveMeta(env.META, meta);
    }
  }
}
async function deleteFolder(env, bucketId, prefix) {
  const objs = await listObjects(env, bucketId, prefix, "");
  if (!objs.length) return 0;
  const bucket = getBuckets(env).find(b => b.id === bucketId);
  let total = 0;
  for (const o of objs) total += o.size;
  for (let i = 0; i < objs.length; i += 1000) {
    const batch = objs.slice(i, i + 1000);
    const xml = `<?xml version="1.0" encoding="UTF-8"?><Delete><Quiet>true</Quiet>${batch
      .map(o => `<Object><Key>${xmlEscape(o.key)}</Key></Object>`).join("")}</Delete>`;
    await s3Fetch(bucket, "POST", "", {
      query: { delete: "" },
      headers: { "Content-Type": "application/xml" },
      body: xml,
    });
  }
  if (total > 0) {
    const meta = await loadMeta(env.META);
    if (meta[bucketId]) {
      meta[bucketId].usedBytes = Math.max(0, (meta[bucketId].usedBytes || 0) - total);
      await saveMeta(env.META, meta);
    }
  }
  return objs.length;
}
async function moveObject(env, srcBucketId, srcKey, dstBucketId, dstKey) {
  const src = getBuckets(env).find(b => b.id === srcBucketId);
  const dst = getBuckets(env).find(b => b.id === dstBucketId);
  if (src.id === dst.id && srcKey === dstKey) return { ok: true };
  const head = await s3Fetch(src, "HEAD", srcKey);
  const size = parseInt(head.headers.get("Content-Length") || "0");
  if (size > COPY_LIMIT) return { error: `文件超过 100MB，无法移动（US3 CopyObject 上限）` };
  const copySource = "/" + src.bucket + "/" + srcKey.split("/").map(encodeURIComponent).join("/");
  const res = await s3Fetch(dst, "PUT", dstKey, { headers: { "x-amz-copy-source": copySource } });
  if (!res.ok) throw new Error(`CopyObject ${res.status}`);
  await deleteObject(env, srcBucketId, srcKey);
  return { ok: true };
}

// ================= 路由 =================
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/" && request.method === "GET") {
      return new Response(HTML, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
    if (path === "/api/login" && request.method === "POST") {
      const { user, pass } = await request.json();
      if (user !== env.ADMIN_USER || pass !== env.ADMIN_PASS) {
        return Response.json({ error: "用户名或密码错误" }, { status: 401 });
      }
      const token = await makeToken(user, env);
      return new Response(JSON.stringify({ ok: true }), {
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": `auth=${token}; HttpOnly; Path=/; Max-Age=86400; SameSite=Lax`,
        },
      });
    }
    if (path === "/api/logout" && request.method === "POST") {
      return new Response(JSON.stringify({ ok: true }), {
        headers: { "Content-Type": "application/json", "Set-Cookie": `auth=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax` },
      });
    }

    if (!(await verifyToken(request, env))) {
      return Response.json({ error: "未登录" }, { status: 401 });
    }

    if (path === "/api/buckets" && request.method === "GET") {
      const buckets = getBuckets(env);
      const meta = await ensureMeta(env.META, buckets);
      return Response.json(buckets.map(b => ({
        id: b.id, displayName: meta[b.id].displayName,
        usedBytes: meta[b.id].usedBytes || 0,
        maxBytes: MAX_BUCKET_BYTES,
        remainingBytes: MAX_BUCKET_BYTES - (meta[b.id].usedBytes || 0),
      })));
    }

    if (path === "/api/buckets/rename" && request.method === "POST") {
      const { bucketId, newName } = await request.json();
      if (!newName || newName.length > 40) return Response.json({ error: "名称无效" }, { status: 400 });
      const meta = await loadMeta(env.META);
      if (!meta[bucketId]) return Response.json({ error: "桶不存在" }, { status: 404 });
      meta[bucketId].displayName = newName;
      await saveMeta(env.META, meta);
      return Response.json({ ok: true });
    }

    if (path === "/api/upload/select" && request.method === "POST") {
      const { size } = await request.json();
      if (typeof size !== "number" || size <= 0) return Response.json({ error: "大小无效" }, { status: 400 });
      const r = await selectBucket(env, size);
      if (r.error) return Response.json({ error: r.error }, { status: 413 });
      return Response.json({ bucketId: r.bucket.id });
    }

    if (path === "/api/upload/create" && request.method === "POST") {
      const { bucketId, key, size } = await request.json();
      const bucket = getBuckets(env).find(b => b.id === bucketId);
      if (!bucket) return Response.json({ error: "桶不存在" }, { status: 404 });
      try { return Response.json(await createMultipart(env, bucket, key, size)); }
      catch (e) { return Response.json({ error: e.message }, { status: 500 }); }
    }

    if (path === "/api/upload/part" && request.method === "POST") {
      const { uploadId, partNumber } = await request.json();
      try { return Response.json(await presignPart(env, uploadId, partNumber)); }
      catch (e) { return Response.json({ error: e.message }, { status: 500 }); }
    }

    if (path === "/api/upload/complete" && request.method === "POST") {
      const { uploadId, parts } = await request.json();
      try { await completeMultipart(env, uploadId, parts); return Response.json({ ok: true }); }
      catch (e) { return Response.json({ error: e.message }, { status: 500 }); }
    }

    if (path === "/api/files" && request.method === "GET") {
      const bucketId = url.searchParams.get("bucketId");
      const prefix = url.searchParams.get("prefix") || "";
      const delimiter = url.searchParams.get("delimiter") || "";
      try { return Response.json(await listObjects(env, bucketId, prefix, delimiter)); }
      catch (e) { return Response.json({ error: e.message }, { status: 500 }); }
    }

    // 下载：支持 forceDirect=1 强制直连（批量下载用）
    if (path === "/api/download" && request.method === "GET") {
      const bucketId = url.searchParams.get("bucketId");
      const key = url.searchParams.get("key");
      const forceDirect = url.searchParams.get("forceDirect") === "1";
      const bucket = getBuckets(env).find(b => b.id === bucketId);
      if (!bucket) return new Response("not found", { status: 404 });
      const settings = await loadSettings(env.META);
      const filename = key.split("/").pop();

      if (settings.proxyDownload && !forceDirect) {
        const h = {};
        const range = request.headers.get("Range");
        if (range) h.Range = range;
        const res = await s3Fetch(bucket, "GET", key, { headers: h });
        const out = new Headers();
        out.set("Content-Type", res.headers.get("Content-Type") || "application/octet-stream");
        out.set("Content-Disposition", `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
        for (const hName of ["Content-Range", "Accept-Ranges", "Content-Length"]) {
          if (res.headers.get(hName)) out.set(hName, res.headers.get(hName));
        }
        return new Response(res.body, { status: res.status, headers: out });
      } else {
        const signedUrl = await s3Presign(bucket, "GET", key, {
          "response-content-disposition": `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`,
        }, 300);
        return Response.json({ url: signedUrl });
      }
    }

    if (path === "/api/delete" && request.method === "POST") {
      const { bucketId, key, isFolder } = await request.json();
      try {
        if (isFolder) {
          const n = await deleteFolder(env, bucketId, key);
          return Response.json({ ok: true, deleted: n });
        }
        await deleteObject(env, bucketId, key);
        return Response.json({ ok: true });
      } catch (e) { return Response.json({ error: e.message }, { status: 500 }); }
    }

    if (path === "/api/move" && request.method === "POST") {
      const { srcBucketId, srcKey, dstBucketId, dstKey } = await request.json();
      try { return Response.json(await moveObject(env, srcBucketId, srcKey, dstBucketId, dstKey)); }
      catch (e) { return Response.json({ error: e.message }, { status: 500 }); }
    }

    if (path === "/api/settings" && request.method === "GET") {
      return Response.json(await loadSettings(env.META));
    }
    if (path === "/api/settings" && request.method === "POST") {
      const s = await request.json();
      await saveSettings(env.META, { proxyDownload: !!s.proxyDownload });
      return Response.json({ ok: true });
    }

    return new Response("Not Found", { status: 404 });
  },
};

// ================= 前端 HTML =================
const HTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>U3 多存储网盘</title>
<style>
:root{--glass:rgba(255,255,255,.12);--border:rgba(255,255,255,.22);--text:#eef2f8;--muted:#94a3b8}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
background:radial-gradient(circle at 20% 15%,#1a2a4a,#0a0f1c 65%,#04060a);color:var(--text);
display:flex;align-items:center;justify-content:center;padding:20px}
.glass{background:var(--glass);border:1px solid var(--border);border-radius:20px;
backdrop-filter:blur(22px) saturate(140%);-webkit-backdrop-filter:blur(22px) saturate(140%);
box-shadow:0 24px 70px rgba(0,0,0,.5)}
.app{width:min(1000px,100%);padding:26px}
h1{font-size:19px;margin:0 0 18px;font-weight:600;display:flex;align-items:center;gap:8px}
.nav{display:flex;gap:10px;margin-bottom:18px}
.nav button{flex:1;padding:10px;border-radius:12px;border:1px solid var(--border);
background:rgba(255,255,255,.06);color:var(--text);cursor:pointer;font-size:13px}
.nav button.on{background:rgba(110,231,255,.15);border-color:#6ee7ff;color:#cfe9ff}
.bucket{display:flex;align-items:center;gap:12px;padding:14px 16px;margin-bottom:10px;
border-radius:14px;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.1)}
.bucket .name{flex:1;font-weight:500}
.bar{width:150px;height:6px;border-radius:99px;background:rgba(255,255,255,.12);overflow:hidden}
.bar i{display:block;height:100%;background:linear-gradient(90deg,#6ee7ff,#7c9cff);border-radius:99px}
.pct{font-size:12px;color:var(--muted);width:42px;text-align:right}
.btn{padding:8px 14px;border-radius:10px;border:1px solid var(--border);
background:rgba(255,255,255,.07);color:var(--text);cursor:pointer;font-size:13px}
.btn:hover{background:rgba(255,255,255,.14)}
.btn.pri{background:rgba(110,231,255,.18);border-color:#6ee7ff;color:#cfe9ff}
.btn.danger{background:rgba(255,80,80,.15);border-color:rgba(255,80,80,.4);color:#ffb4b4}
.progress{height:8px;border-radius:99px;background:rgba(255,255,255,.1);margin-top:12px;overflow:hidden;display:none}
.progress i{height:100%;width:0;display:block;background:linear-gradient(90deg,#6ee7ff,#a78bfa);transition:width .15s}
.status{font-size:13px;color:var(--muted);margin-top:8px;min-height:18px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.crumb{font-size:13px;color:var(--muted);flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.file-row{display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:10px;
background:rgba(255,255,255,.04);margin-bottom:6px;font-size:13px}
.file-row .k{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:pointer}
.file-row .k.folder{color:#cfe9ff}
.file-row .sz{color:var(--muted);font-size:12px;min-width:70px;text-align:right}
.toast{position:fixed;top:20px;left:50%;transform:translateX(-50%);padding:10px 18px;border-radius:12px;
font-size:13px;background:rgba(20,30,50,.9);backdrop-filter:blur(12px);
border:1px solid rgba(255,255,255,.18);display:none;z-index:99}
.hidden{display:none!important}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;z-index:100}
.modal-box{width:min(420px,90%);padding:22px}
.modal-box h3{margin:0 0 14px;font-size:15px}
.modal-box input,.modal-box select{width:100%;padding:10px;margin-bottom:10px;border-radius:10px;
border:1px solid var(--border);background:rgba(0,0,0,.25);color:#fff;font-size:13px}
.login-box{width:min(420px,100%)}
.login-box input{width:100%;padding:11px;margin-bottom:10px;border-radius:10px;
border:1px solid var(--border);background:rgba(0,0,0,.25);color:#fff}
</style>
</head>
<body>

<div id="loginView" class="app glass login-box">
  <h1>☁️ U3 网盘登录</h1>
  <input id="lu" placeholder="用户名" autocomplete="username">
  <input id="lp" type="password" placeholder="密码" autocomplete="current-password">
  <button class="btn pri" style="width:100%" onclick="doLogin()">登录</button>
  <div class="status" id="loginStatus"></div>
</div>

<div id="mainView" class="app glass hidden">
  <div style="display:flex;align-items:center;justify-content:space-between">
    <h1>☁️ U3 多存储网盘</h1>
    <button class="btn" onclick="doLogout()">登出</button>
  </div>

  <div class="nav">
    <button id="tabDrive" class="on" onclick="switchTab('drive')">网盘</button>
    <button id="tabSettings" onclick="switchTab('settings')">设置</button>
  </div>

  <div id="driveView">
    <div id="buckets"></div>
    <div id="browserPanel" class="hidden">
      <div class="toolbar">
        <span class="crumb" id="crumb">/</span>
        <button class="btn" onclick="goUp()">上级</button>
        <button class="btn pri" onclick="openUpload()">批量上传</button>
        <button class="btn" onclick="batchDownloadSelected()">批量下载</button>
        <button class="btn" onclick="deleteSelectedFiles()">删除选中</button>
        <button class="btn" onclick="openMove()">移动选中</button>
        <button class="btn danger" onclick="deleteFolderPrompt()">删除文件夹</button>
        <button class="btn" onclick="closeBrowser()">关闭</button>
      </div>
      <div id="fileList"></div>
      <input type="file" id="fileInput" multiple hidden>
      <div class="progress" id="progress"><i id="bar"></i></div>
      <div class="status" id="uploadStatus"></div>
    </div>
  </div>

  <div id="settingsView" class="hidden">
    <h3 style="margin-top:0">下载代理</h3>
    <p style="font-size:13px;color:var(--muted)">
      关闭时下载用预签名 URL 直连 U3；开启后由 Worker 流式转发（可隐藏源站、支持 Range）。
      上传始终走预签名直连分片。批量下载强制直连，不走代理。
    </p>
    <label style="display:flex;align-items:center;gap:8px;font-size:14px">
      <input type="checkbox" id="proxyToggle" onchange="saveSettings()"> 启用 Worker 代理下载（仅单个文件）
    </label>
  </div>
</div>

<div id="moveModal" class="modal hidden">
  <div class="modal-box glass">
    <h3>移动选中的文件</h3>
    <select id="moveTargetBucket"></select>
    <input id="moveTargetPrefix" placeholder="目标前缀，例如 folder/ （留空=根目录）">
    <div style="display:flex;gap:8px">
      <button class="btn pri" style