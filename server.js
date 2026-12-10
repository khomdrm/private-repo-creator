import "dotenv/config";
import express from "express";
import helmet from "helmet";
import crypto from "node:crypto";

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "10kb" }));

const required = ["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "SESSION_SECRET", "APP_BASE_URL"];
for (const key of required) {
  if (!process.env[key]) {
    console.error(`Missing required environment variable: ${key}`);
    process.exit(1);
  }
}

const key = crypto.createHash("sha256").update(process.env.SESSION_SECRET).digest();
const cookieName = "repo_creator_session";
const callbackUrl = new URL("/auth/github/callback", process.env.APP_BASE_URL).toString();

function seal(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]).toString("base64url");
}

function unseal(value) {
  try {
    const data = Buffer.from(value, "base64url");
    const iv = data.subarray(0, 12);
    const tag = data.subarray(12, 28);
    const encrypted = data.subarray(28);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return JSON.parse(Buffer.concat([decipher.update(encrypted), decipher.final()]).toString("utf8"));
  } catch {
    return null;
  }
}

function setSession(res, session) {
  const secure = isProduction ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${cookieName}=${seal(session)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${secure}`);
}

function clearSession(res) {
  const secure = isProduction ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${cookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`);
}

function getSession(req) {
  const raw = req.headers.cookie?.split(";").map(v => v.trim()).find(v => v.startsWith(cookieName + "="));
  return raw ? unseal(decodeURIComponent(raw.slice(cookieName.length + 1))) : null;
}

app.get("/health", (_req, res) => res.json({ ok: true }));

app.get("/", (req, res) => {
  const session = getSession(req);
  res.type("html").send(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Private GitHub Repo Creator</title><style>
*{box-sizing:border-box}body{font-family:system-ui,sans-serif;background:#f6f8fa;color:#24292f;margin:0;padding:32px 16px}
main{max-width:520px;margin:8vh auto;background:white;padding:28px;border:1px solid #d0d7de;border-radius:14px}
h1{font-size:25px;margin-top:0}p{color:#57606a;line-height:1.5}label{display:block;font-weight:600;margin:20px 0 8px}
input{width:100%;padding:12px;border:1px solid #d0d7de;border-radius:8px;font:inherit}
button,.link{display:inline-block;margin-top:16px;padding:12px 16px;border:0;border-radius:8px;background:#1f883d;color:white;font:inherit;font-weight:600;text-decoration:none;cursor:pointer}
.secondary{background:#57606a}#message{margin-top:16px;white-space:pre-wrap}
</style></head><body><main>
<h1>Private GitHub Repo Creator</h1>
${session?.accessToken ? `<p>Connected to GitHub as <strong>${escapeHtml(session.login || "your account")}</strong>.</p>
<form id="create"><label for="name">Repository name</label><input id="name" name="name" required maxlength="100" pattern="[A-Za-z0-9._-]+" placeholder="my-new-project"><button type="submit">Create private repository</button></form>
<p><a class="link secondary" href="/logout">Disconnect</a></p><div id="message" role="status"></div>
<script>
document.getElementById("create").addEventListener("submit",async e=>{
 e.preventDefault();const message=document.getElementById("message");message.textContent="Creating repository…";
 try{const r=await fetch("/api/repos",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({name:document.getElementById("name").value})});const d=await r.json();
 if(!r.ok)throw new Error(d.error||"Could not create repository");
 message.textContent="Created: "+d.html_url;message.innerHTML="Created: <a target=\"_blank\" rel=\"noopener\" href=\""+d.html_url+"\">"+d.full_name+"</a>";
 }catch(err){message.textContent=err.message}
});
</script>` : `<p>Connect your GitHub account, then create private repositories with one click.</p><a class="link" href="/auth/github">Connect GitHub</a>`}
</main></body></html>`);
});

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
}

app.get("/auth/github", (_req, res) => {
  const state = crypto.randomBytes(24).toString("hex");
  const secure = isProduction ? "; Secure" : "";
  res.setHeader("Set-Cookie", `oauth_state=${state}; HttpOnly; SameSite=Lax; Path=/; Max-Age=600${secure}`);
  const url = new URL("https://github.com/login/oauth/authorize");
  url.searchParams.set("client_id", process.env.GITHUB_CLIENT_ID);
  url.searchParams.set("redirect_uri", callbackUrl);
  url.searchParams.set("scope", "repo");
  url.searchParams.set("state", state);
  res.redirect(url.toString());
});

app.get("/auth/github/callback", async (req, res) => {
  const cookies = Object.fromEntries((req.headers.cookie || "").split(";").filter(Boolean).map(v => {
    const i = v.trim().indexOf("="); return [v.trim().slice(0, i), v.trim().slice(i + 1)];
  }));
  const secure = isProduction ? "; Secure" : "";
  res.setHeader("Set-Cookie", `oauth_state=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`);
  if (!req.query.code || !req.query.state || !cookies.oauth_state || req.query.state !== cookies.oauth_state) {
    return res.status(400).send("GitHub sign-in could not be verified. Please try again.");
  }
  try {
    const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: process.env.GITHUB_CLIENT_ID, client_secret: process.env.GITHUB_CLIENT_SECRET, code: req.query.code, redirect_uri: callbackUrl })
    });
    const tokenData = await tokenResponse.json();
    if (!tokenData.access_token) throw new Error("GitHub did not return an access token.");
    const userResponse = await fetch("https://api.github.com/user", {
      headers: { Authorization: `Bearer ${tokenData.access_token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" }
    });
    if (!userResponse.ok) throw new Error("Could not read your GitHub profile.");
    const user = await userResponse.json();
    setSession(res, { accessToken: tokenData.access_token, login: user.login });
    res.redirect("/");
  } catch (error) {
    console.error("GitHub OAuth error:", error.message);
    res.status(500).send("GitHub sign-in failed. Please try again.");
  }
});

app.post("/api/repos", async (req, res) => {
  const session = getSession(req);
  if (!session?.accessToken) return res.status(401).json({ error: "Connect GitHub first." });
  const name = String(req.body?.name || "").trim();
  if (!/^[A-Za-z0-9._-]{1,100}$/.test(name)) {
    return res.status(400).json({ error: "Use 1–100 letters, numbers, dots, hyphens or underscores." });
  }
  try {
    const response = await fetch("https://api.github.com/user/repos", {
      method: "POST",
      headers: { Authorization: `Bearer ${session.accessToken}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json" },
      body: JSON.stringify({ name, private: true, auto_init: true })
    });
    const data = await response.json();
    if (!response.ok) {
      const message = response.status === 422 ? "That repository name may already be taken." : (data.message || "GitHub could not create the repository.");
      return res.status(response.status).json({ error: message });
    }
    res.status(201).json({ full_name: data.full_name, html_url: data.html_url });
  } catch (error) {
    console.error("Repository creation error:", error.message);
    res.status(500).json({ error: "Could not reach GitHub. Please try again." });
  }
});

app.get("/logout", (_req, res) => {
  clearSession(res);
  res.redirect("/");
});

app.listen(PORT, () => console.log(`Server listening on port ${PORT}`));