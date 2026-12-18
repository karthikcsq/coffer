// The link's secret lives in the URL fragment, which browsers never send to the
// server. Read it, drop it from the address bar, then send it once in a POST body.
const $ = id => document.getElementById(id);
const token = location.hash.slice(1);
const reset = location.pathname === "/reset";
history.replaceState(null, "", location.pathname);
if (reset) {
  $("title").textContent = "Choose a new password";
  $("name-field").remove();
}
if (!token) {
  $("error").textContent = "This link is incomplete. Open the full link your admin sent.";
  $("account").hidden = true;
}
$("account").onsubmit = async e => {
  e.preventDefault();
  $("error").textContent = "";
  if ($("password").value !== $("confirm").value) {
    $("error").textContent = "Passwords do not match.";
    return;
  }
  const body = { token, password: $("password").value };
  if (!reset) body.username = $("username").value;
  const button = e.submitter || $("account").querySelector("button");
  button.disabled = true;
  try {
    const r = await fetch(reset ? "/api/local/reset" : "/api/local/join", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const doc = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(doc.error || "Request failed");
    if (!reset) return location.replace("/");
    $("account").hidden = true;
    $("done").hidden = false;
  } catch (err) {
    $("error").textContent = err.message;
  } finally {
    button.disabled = false;
  }
};
