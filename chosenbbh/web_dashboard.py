"""Browser control room for the ChosenBBH server."""

from fastapi.responses import HTMLResponse, RedirectResponse, Response


_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>ChosenBBH</title>
  <link rel="stylesheet" href="/app/assets/app.css">
</head>
<body>
  <div class="ambient ambient-one"></div>
  <div class="ambient ambient-two"></div>
  <div class="shell">
    <aside class="sidebar">
      <a class="brand" href="/app" aria-label="ChosenBBH overview">
        <span class="brand-mark">CB</span>
        <span><strong>ChosenBBH</strong><small>Security operations</small></span>
      </a>
      <nav aria-label="Main navigation">
        <button class="nav-item active" data-view="overview"><span>01</span>Overview</button>
        <button class="nav-item" data-view="hunting"><span>02</span>Hunting</button>
        <button class="nav-item" data-view="findings"><span>03</span>Findings</button>
        <button class="nav-item" data-view="reports"><span>04</span>Reports</button>
        <button class="nav-item" data-view="connections"><span>05</span>Connections</button>
        <button class="nav-item" data-view="team"><span>06</span>Team</button>
      </nav>
      <div class="scope-note">
        <span class="eyebrow">Authorization</span>
        <strong>Scope comes first.</strong>
        <p>ChosenBBH runs only the checks permitted by the selected program or owned target.</p>
      </div>
      <button id="logout" class="text-button hidden">Sign out</button>
    </aside>

    <main>
      <header class="topbar">
        <div>
          <span class="eyebrow">Control room</span>
          <h1 id="view-title">Overview</h1>
        </div>
        <div class="top-actions">
          <div class="connection"><i id="connection-dot"></i><span id="connection-text">Sign in required</span></div>
          <button id="refresh" class="icon-button" aria-label="Refresh data">↻</button>
          <div id="identity" class="identity hidden"></div>
        </div>
      </header>

      <section id="notice" class="notice hidden" role="status"></section>

      <section id="overview" class="view active">
        <div class="hero">
          <div>
            <span class="eyebrow">Live security workspace</span>
            <h2>See the hunt.<br><em>Trust the proof.</em></h2>
            <p>One place for authorized jobs, scanner activity, independent rechecks and evidence-backed reports.</p>
          </div>
          <button id="start-private-test" class="primary-button" disabled>
            <span>Run private test</span><b>→</b>
          </button>
        </div>

        <div class="metric-grid">
          <article class="metric"><span>Engine</span><strong id="metric-engine">—</strong><small id="metric-engine-note">Waiting for sign in</small></article>
          <article class="metric"><span>Active work</span><strong id="metric-active">—</strong><small>Recorded running jobs</small></article>
          <article class="metric"><span>Suspected findings</span><strong id="metric-findings">—</strong><small>Not yet validated</small></article>
          <article class="metric"><span>Proof runs</span><strong id="metric-proof">—</strong><small>Independent rechecks</small></article>
        </div>

        <div class="content-grid">
          <article class="panel span-two">
            <div class="panel-heading"><div><span class="eyebrow">Activity</span><h3>Recent private scans</h3></div><span id="scan-count" class="pill">0 jobs</span></div>
            <div class="table-wrap">
              <table><thead><tr><th>Job</th><th>Status</th><th>Tools</th><th>Started</th></tr></thead><tbody id="scan-rows"><tr><td colspan="4" class="empty">Sign in to load activity.</td></tr></tbody></table>
            </div>
          </article>
          <article id="target-create-panel" class="panel">
            <div class="panel-heading"><div><span class="eyebrow">Workers</span><h3>Execution health</h3></div></div>
            <div id="worker-list" class="status-list"><div class="empty">No worker data yet.</div></div>
          </article>
          <article class="panel span-three">
            <div class="panel-heading"><div><span class="eyebrow">Capabilities</span><h3>Tool capability status</h3></div><span class="pill">Evidence, not promises</span></div>
            <div id="tool-list" class="tool-grid"><div class="empty">Sign in to load tool capabilities.</div></div>
          </article>
        </div>
      </section>

      <section id="hunting" class="view">
        <div class="section-intro">
          <div><span class="eyebrow">Scope before execution</span><h2>Authorized hunting</h2></div>
          <p>Add a private system you own, record the authorization, then run a bounded test through isolated scan and proof workers.</p>
        </div>
        <div class="content-grid">
          <article class="panel">
            <div class="panel-heading"><div><span class="eyebrow">Owned target</span><h3>Add a private target</h3></div></div>
            <form id="target-form" class="stack-form">
              <label>Name<input id="target-label" maxlength="120" placeholder="Internal test site" required></label>
              <label>Exact origin<input id="target-origin" type="url" maxlength="2048" placeholder="http://192.168.1.20:8080" required></label>
              <label>Authorization record<textarea id="target-authorization" maxlength="2048" placeholder="I own and authorize testing of this private fixture." required></textarea></label>
              <p class="form-help">Private targets accept localhost or private IP addresses. Public programs require a verified scope connection and are not silently treated as authorized.</p>
              <button class="primary-button wide" type="submit"><span>Save authorized target</span><b>→</b></button>
            </form>
          </article>
          <article class="panel span-two">
            <div class="panel-heading"><div><span class="eyebrow">Execution scope</span><h3>Registered targets</h3></div><span id="target-count" class="pill">0 targets</span></div>
            <div id="target-list" class="target-list"><div class="empty">Sign in to load targets.</div></div>
          </article>
          <article class="panel span-three connection-callout">
            <div><span class="eyebrow">Bug-bounty programs</span><h3>Public targets need imported program scope</h3><p>HackerOne, Bugcrowd, Intigriti and YesWeHack connections will bind exact in-scope assets, permitted methods and rate limits before a worker can run.</p></div>
            <span class="state queued">Scope adapter next</span>
          </article>
          <article id="source-create-panel" class="panel">
            <div class="panel-heading"><div><span class="eyebrow">Offline source</span><h3>Add a server source folder</h3></div></div>
            <form id="source-project-form" class="stack-form">
              <label>Name<input id="source-project-label" maxlength="120" placeholder="Application source" required></label>
              <label>Folder inside the research directory<input id="source-project-path" maxlength="500" placeholder="my-project" required></label>
              <label>Authorization record<textarea id="source-project-authorization" maxlength="2048" placeholder="I own or am authorized to analyze this source." required></textarea></label>
              <p class="form-help">Place the project inside ChosenBBH's private research folder on the server. The workers receive that folder read-only and have no Internet-facing network.</p>
              <button class="primary-button wide" type="submit"><span>Save source project</span><b>→</b></button>
            </form>
          </article>
          <article class="panel span-two">
            <div class="panel-heading"><div><span class="eyebrow">Source scope</span><h3>Registered source projects</h3></div><span id="source-project-count" class="pill">0 projects</span></div>
            <div id="source-project-list" class="target-list"><div class="empty">Sign in to load source projects.</div></div>
          </article>
        </div>
      </section>
      <section id="findings" class="view">
        <div class="section-intro">
          <div><span class="eyebrow">Evidence classification</span><h2>Findings</h2></div>
          <p>Scanner signals and independent reproduction are shown separately. Neither is silently promoted to a verified vulnerability.</p>
        </div>
        <div id="finding-list" class="finding-list"><div class="empty">Sign in to load findings.</div></div>
        <div class="section-intro secondary-section">
          <div><span class="eyebrow">Offline source evidence</span><h2>Source findings</h2></div>
          <p>Code, dependency, secret, configuration, cloud and container signals are redacted and independently rerun.</p>
        </div>
        <div id="source-finding-list" class="finding-list"><div class="empty">Sign in to load source findings.</div></div>
      </section>
      <section id="reports" class="view">
        <div class="section-intro">
          <div><span class="eyebrow">Evidence-bound output</span><h2>Reports</h2></div>
          <p>Download a professional assessment generated from the saved scan and proof records. Reports never imply submission permission.</p>
        </div>
        <div id="report-list" class="report-list"><div class="empty">Sign in to load reports.</div></div>
        <div class="section-intro secondary-section">
          <div><span class="eyebrow">Offline source evidence</span><h2>Source reports</h2></div>
          <p>Each report binds the captured source manifest, scanner result and independent rerun.</p>
        </div>
        <div id="source-report-list" class="report-list"><div class="empty">Sign in to load source reports.</div></div>
      </section>
      <section id="connections" class="view">
        <div class="section-intro">
          <div><span class="eyebrow">Private integrations</span><h2>Connections</h2></div>
          <p>Start account setup here, then review the exact program scope before any target testing. A historical read does not prove current credentials or permission.</p>
        </div>
        <div id="platform-list" class="platform-grid"><div class="empty">Sign in to load platform connections.</div></div>
        <article class="panel connection-boundary">
          <span class="eyebrow">Execution boundary</span>
          <h3>Setup never starts a hunt</h3>
          <p>These controls create a private setup task only. Testing remains disabled until account identity, current credentials, program policy, exact in-scope assets and permitted methods are separately verified.</p>
        </article>
      </section>
      <section id="team" class="view">
        <div class="section-intro">
          <div><span class="eyebrow">Shared operations</span><h2>Your team</h2></div>
          <p>Researchers and reviewers can follow authorized work, evidence and reports. Only the owner can change scope or start execution.</p>
        </div>
        <div class="content-grid">
          <article id="team-invite-panel" class="panel">
            <div class="panel-heading"><div><span class="eyebrow">Owner control</span><h3>Invite a teammate</h3></div></div>
            <form id="invite-form" class="stack-form">
              <label>Email<input id="invite-email" type="email" maxlength="254" placeholder="reviewer@example.com" required></label>
              <label>Role<select id="invite-role" class="schedule-select wide"><option value="reviewer">Reviewer</option><option value="researcher">Researcher</option></select></label>
              <p class="form-help">The invitation expires after 24 hours. Share the token privately with the intended person.</p>
              <button class="primary-button wide" type="submit"><span>Create invitation</span><b>→</b></button>
            </form>
            <div id="invitation-secret" class="invitation-secret hidden" aria-live="polite"></div>
          </article>
          <article class="panel span-two">
            <div class="panel-heading"><div><span class="eyebrow">Membership</span><h3>People and invitations</h3></div><span id="member-count" class="pill">0 people</span></div>
            <div id="team-members" class="team-list"><div class="empty">Sign in to load the team.</div></div>
          </article>
          <article class="panel span-three">
            <div class="panel-heading"><div><span class="eyebrow">Updates</span><h3>Team notifications</h3></div><span id="notification-count" class="pill">0 unread</span></div>
            <div id="team-notifications" class="notification-list"><div class="empty">No team notifications loaded.</div></div>
          </article>
        </div>
      </section>
    </main>
  </div>

  <dialog id="login-dialog">
    <form id="login-form" method="dialog">
      <div class="login-mark">CB</div>
      <span class="eyebrow">Private control room</span>
      <h2>Sign in to ChosenBBH</h2>
      <p>Use the owner account created during server setup.</p>
      <label>Email<input id="email" name="email" type="email" autocomplete="username" required></label>
      <label>Password<input id="password" name="password" type="password" autocomplete="current-password" required></label>
      <label>Authentication code <small>optional</small><input id="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6"></label>
      <div id="login-error" class="form-error" role="alert"></div>
      <button class="primary-button wide" type="submit"><span>Enter control room</span><b>→</b></button>
      <button id="show-register" class="text-button wide" type="button">I have an invitation</button>
    </form>
  </dialog>
  <dialog id="register-dialog">
    <form id="register-form" method="dialog">
      <div class="login-mark">CB</div>
      <span class="eyebrow">Team invitation</span>
      <h2>Join ChosenBBH</h2>
      <p>Use the private invitation token sent by the workspace owner.</p>
      <label>Invitation token<input id="register-invitation" autocomplete="off" minlength="32" maxlength="128" required></label>
      <label>Email<input id="register-email" type="email" autocomplete="username" required></label>
      <label>Password <small>12 characters minimum</small><input id="register-password" type="password" autocomplete="new-password" minlength="12" maxlength="256" required></label>
      <div id="register-error" class="form-error" role="alert"></div>
      <button class="primary-button wide" type="submit"><span>Create team account</span><b>→</b></button>
      <button id="show-login" class="text-button wide" type="button">Back to sign in</button>
    </form>
  </dialog>
  <script src="/app/assets/app.js" defer></script>
</body>
</html>

"""


_CSS = """
:root{--bg:#07100d;--surface:#0c1713;--surface2:#12211b;--line:#243a31;--text:#edf6f1;--muted:#8ea49a;--lime:#b9f565;--mint:#62d7a3;--amber:#f6bd5f;--red:#ff7b71;--shadow:0 30px 80px #0008;font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);overflow-x:hidden}.ambient{position:fixed;border-radius:50%;filter:blur(90px);opacity:.14;pointer-events:none}.ambient-one{width:540px;height:540px;background:var(--mint);top:-260px;right:-180px}.ambient-two{width:420px;height:420px;background:#689dff;bottom:-280px;left:22%}.shell{position:relative;display:grid;grid-template-columns:260px 1fr;min-height:100vh}.sidebar{position:sticky;top:0;height:100vh;padding:28px 22px;border-right:1px solid var(--line);background:#07100de8;backdrop-filter:blur(24px);display:flex;flex-direction:column}.brand{display:flex;align-items:center;gap:13px;color:var(--text);text-decoration:none;margin-bottom:42px}.brand-mark,.login-mark{display:grid;place-items:center;width:44px;height:44px;border-radius:13px;color:#0a120f;background:var(--lime);font-weight:900;letter-spacing:-.06em}.brand strong{display:block;font-size:18px}.brand small{display:block;color:var(--muted);font-size:10px;letter-spacing:.14em;text-transform:uppercase;margin-top:3px}nav{display:grid;gap:7px}.nav-item{appearance:none;border:0;background:transparent;color:var(--muted);font:inherit;text-align:left;padding:12px 14px;border-radius:11px;cursor:pointer;display:flex;gap:13px;align-items:center}.nav-item span{font:600 10px ui-monospace,SFMono-Regular,Menlo,monospace;color:#597167}.nav-item:hover,.nav-item.active{color:var(--text);background:var(--surface2)}.nav-item.active span{color:var(--lime)}.scope-note{margin-top:auto;padding:18px;border:1px solid var(--line);border-radius:15px;background:linear-gradient(145deg,#102019,#0b1511)}.scope-note strong{display:block;margin:8px 0;font-size:14px}.scope-note p{margin:0;color:var(--muted);font-size:12px;line-height:1.55}.text-button{margin-top:14px;border:0;background:transparent;color:var(--muted);cursor:pointer;padding:9px}.text-button:hover{color:var(--text)}main{min-width:0;padding:0 42px 56px}.topbar{height:104px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);margin-bottom:32px}.topbar h1{font-size:22px;margin:4px 0 0}.eyebrow{font:700 10px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mint);letter-spacing:.15em;text-transform:uppercase}.top-actions,.connection{display:flex;align-items:center;gap:12px}.connection{font-size:12px;color:var(--muted)}.connection i{width:8px;height:8px;border-radius:50%;background:#596761;box-shadow:0 0 0 4px #59676118}.connection.online i{background:var(--mint);box-shadow:0 0 0 4px #62d7a31e}.icon-button{width:39px;height:39px;border:1px solid var(--line);border-radius:11px;background:var(--surface);color:var(--text);font-size:20px;cursor:pointer}.icon-button:hover{border-color:#4c6c5f}.identity{padding:10px 13px;border:1px solid var(--line);border-radius:11px;color:var(--muted);font-size:12px}.notice{margin-bottom:20px;padding:13px 16px;border:1px solid #6b5627;background:#2d2412;color:#ffe1a8;border-radius:12px;font-size:13px}.notice.error{border-color:#683632;background:#291210;color:#ffc2bc}.hero{display:flex;justify-content:space-between;align-items:flex-end;padding:34px 36px;border:1px solid var(--line);border-radius:22px;background:radial-gradient(circle at 90% 0,#1a4a3866,transparent 42%),linear-gradient(135deg,#10211a,#0a1411);box-shadow:var(--shadow)}.hero h2{font-size:clamp(36px,5vw,68px);letter-spacing:-.055em;line-height:.95;margin:13px 0 18px}.hero h2 em{font-style:normal;color:var(--lime)}.hero p{color:var(--muted);max-width:610px;line-height:1.6;margin:0}.primary-button{border:0;border-radius:13px;background:var(--lime);color:#07100d;font-weight:800;padding:15px 18px;display:flex;align-items:center;justify-content:space-between;gap:28px;cursor:pointer;box-shadow:0 12px 34px #b9f5651f}.primary-button:hover:not(:disabled){transform:translateY(-1px);filter:brightness(1.04)}.primary-button:disabled{opacity:.42;cursor:not-allowed}.metric-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin:22px 0}.metric{padding:22px;border:1px solid var(--line);border-radius:16px;background:var(--surface)}.metric span,.metric small{display:block;color:var(--muted);font-size:11px}.metric strong{display:block;font-size:26px;margin:10px 0 5px;letter-spacing:-.03em}.content-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:15px}.panel{border:1px solid var(--line);border-radius:17px;background:var(--surface);padding:21px;min-width:0}.span-two{grid-column:span 2}.span-three{grid-column:span 3}.panel-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:18px}.panel-heading h3{margin:5px 0 0;font-size:17px}.pill{border:1px solid var(--line);border-radius:999px;padding:6px 9px;color:var(--muted);font-size:10px;white-space:nowrap}.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;font-size:12px}th{text-align:left;color:var(--muted);font-weight:500;padding:10px;border-bottom:1px solid var(--line)}td{padding:13px 10px;border-bottom:1px solid #17261f;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}.state{display:inline-flex;padding:5px 8px;border-radius:999px;background:#253529;color:#bad7c9;font-size:10px}.state.succeeded{background:#173728;color:#7bf0b2}.state.failed{background:#3a1918;color:#ffaaa3}.state.running,.state.queued{background:#3b311a;color:#ffd27b}.status-list{display:grid;gap:10px}.status-row{display:flex;align-items:center;justify-content:space-between;padding:12px 0;border-bottom:1px solid #17261f}.status-row:last-child{border:0}.status-row span{font-size:12px}.status-row small{color:var(--muted)}.status-indicator{width:9px;height:9px;border-radius:50%;background:#5c6b65}.status-indicator.good{background:var(--mint);box-shadow:0 0 14px #62d7a366}.tool-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.tool{border:1px solid #1d3128;background:#0a1511;padding:14px;border-radius:12px}.tool strong{display:block;font-size:13px;margin-bottom:7px}.tool small{color:var(--muted);line-height:1.45}.empty{color:var(--muted);padding:18px 0;font-size:12px}.view{display:none}.view.active{display:block}.empty-state{min-height:520px;display:grid;place-content:center;text-align:center;border:1px dashed #2d463b;border-radius:22px;background:#0a15118a;padding:40px}.empty-state span{color:var(--lime);font:700 12px ui-monospace,SFMono-Regular,Menlo,monospace}.empty-state h2{font-size:42px;letter-spacing:-.04em;margin:13px}.empty-state p{max-width:570px;color:var(--muted);line-height:1.65;margin:0}dialog{width:min(470px,calc(100% - 30px));border:1px solid var(--line);border-radius:22px;padding:0;background:#0b1612;color:var(--text);box-shadow:0 40px 120px #000c}dialog::backdrop{background:#020604d9;backdrop-filter:blur(10px)}#login-form,#register-form{padding:34px}.login-mark{margin-bottom:22px}#login-form h2,#register-form h2{font-size:30px;letter-spacing:-.04em;margin:9px 0}#login-form>p,#register-form>p{color:var(--muted);line-height:1.55;margin:0 0 24px}label{display:block;color:#c8d8d0;font-size:12px;margin:15px 0}label small{color:var(--muted)}input{display:block;width:100%;margin-top:7px;border:1px solid var(--line);border-radius:11px;background:#07100d;color:var(--text);padding:13px 14px;font:inherit;outline:none}input:focus{border-color:var(--mint);box-shadow:0 0 0 3px #62d7a317}.form-error{min-height:19px;color:#ff9a91;font-size:12px;margin:8px 0}.wide{width:100%}.hidden{display:none!important}@media(max-width:1000px){.shell{grid-template-columns:210px 1fr}main{padding:0 24px 40px}.metric-grid{grid-template-columns:repeat(2,1fr)}.content-grid{grid-template-columns:1fr}.span-two,.span-three{grid-column:auto}.tool-grid{grid-template-columns:repeat(2,1fr)}}@media(max-width:720px){.shell{display:block}.sidebar{position:relative;height:auto;border-right:0;border-bottom:1px solid var(--line);padding:18px}.brand{margin-bottom:16px}nav{grid-template-columns:repeat(6,1fr);overflow:auto}.nav-item{justify-content:center;padding:10px}.nav-item span,.nav-item:not(.active){font-size:0}.nav-item:not(.active)::first-letter{font-size:12px}.scope-note{display:none}main{padding:0 16px 34px}.topbar{height:82px}.identity{display:none!important}.connection span{display:none}.hero{display:block;padding:26px}.hero .primary-button{margin-top:24px;width:100%}.hero h2{font-size:43px}.metric-grid{grid-template-columns:1fr 1fr}.tool-grid{grid-template-columns:1fr}}@media(max-width:430px){.metric-grid{grid-template-columns:1fr}.top-actions{gap:7px}}
"""


_EXTRA_CSS = """
.section-intro{display:flex;justify-content:space-between;align-items:end;gap:30px;margin:8px 0 24px}.section-intro.secondary-section{margin-top:52px;padding-top:30px;border-top:1px solid var(--line)}.section-intro h2{font-size:42px;letter-spacing:-.04em;margin:7px 0 0}.section-intro p{max-width:560px;color:var(--muted);line-height:1.6;margin:0}.stack-form label:first-child{margin-top:0}.stack-form textarea{display:block;width:100%;min-height:98px;resize:vertical;margin-top:7px;border:1px solid var(--line);border-radius:11px;background:#07100d;color:var(--text);padding:13px 14px;font:inherit;outline:none}.stack-form textarea:focus{border-color:var(--mint);box-shadow:0 0 0 3px #62d7a317}.form-help{color:var(--muted);font-size:11px;line-height:1.55}.target-list{display:grid;gap:11px}.target-card{display:grid;grid-template-columns:1fr auto;gap:18px;align-items:center;border:1px solid #1d3128;background:#0a1511;padding:16px;border-radius:13px}.target-card h4{margin:0 0 6px;font-size:14px}.target-card p{margin:0;color:var(--muted);font:11px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}.target-card .target-meta{display:flex;flex-wrap:wrap;gap:7px;margin-top:10px}.target-actions{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:8px}.schedule-select{border:1px solid var(--line);border-radius:10px;background:var(--surface2);color:var(--text);padding:9px 10px;font-weight:700}.secondary-button{border:1px solid var(--line);border-radius:10px;background:var(--surface2);color:var(--text);padding:10px 13px;font-weight:700;cursor:pointer}.secondary-button:hover:not(:disabled){border-color:var(--mint)}.secondary-button:disabled{opacity:.42;cursor:not-allowed}.danger-button{color:#ffaaa3}.connection-callout{display:flex;align-items:center;justify-content:space-between;gap:24px}.connection-callout h3{margin:6px 0}.connection-callout p{color:var(--muted);margin:0;line-height:1.55}@media(max-width:1000px){.section-intro{display:block}.section-intro p{margin-top:12px}.connection-callout{display:block}.connection-callout>.state{display:inline-flex;margin-top:15px}}@media(max-width:720px){.target-card{grid-template-columns:1fr}.target-actions{justify-content:flex-start}}
"""


_CONNECTION_CSS = """
.platform-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:15px;margin-bottom:15px}.platform-card{border:1px solid var(--line);border-radius:17px;background:var(--surface);padding:21px}.platform-head{display:flex;justify-content:space-between;gap:16px;align-items:flex-start}.platform-card h3{margin:5px 0 0;font-size:19px}.platform-card>p{color:var(--muted);line-height:1.55;font-size:12px}.reader-list{display:grid;gap:7px;margin:18px 0}.reader{display:flex;justify-content:space-between;gap:12px;border-top:1px solid #17261f;padding-top:9px;font-size:11px}.reader span{color:var(--muted)}.platform-actions{display:flex;align-items:center;gap:8px}.connection-boundary{margin-top:15px}.connection-boundary h3{margin:7px 0}.connection-boundary p{color:var(--muted);line-height:1.6;margin:0;max-width:900px}@media(max-width:850px){.platform-grid{grid-template-columns:1fr}}
"""


_REPORT_CSS = """
.finding-list,.report-list{display:grid;gap:14px}.finding-card,.report-card{border:1px solid var(--line);border-radius:17px;background:var(--surface);padding:21px}.finding-head,.report-head{display:flex;align-items:flex-start;justify-content:space-between;gap:18px}.finding-card h3,.report-card h3{margin:6px 0 0;font-size:18px}.finding-card p,.report-card p{color:var(--muted);line-height:1.55;margin:13px 0;font-size:12px}.finding-meta,.report-meta{display:flex;flex-wrap:wrap;gap:8px}.proof-box{margin-top:16px;padding:13px;border:1px solid #1d3128;border-radius:12px;background:#0a1511}.proof-box strong{display:block;font-size:12px}.proof-box small{display:block;color:var(--muted);line-height:1.5;margin-top:5px}.report-actions{display:flex;justify-content:flex-end;margin-top:17px}.classification{color:var(--amber)}@media(max-width:720px){.finding-head,.report-head{display:block}.finding-head>.state,.report-head>.state{margin-top:12px}}
"""


_TEAM_CSS = """
.team-list,.notification-list{display:grid;gap:9px}.team-row,.notification-row{display:grid;grid-template-columns:1fr auto;gap:16px;align-items:center;padding:14px;border:1px solid #1d3128;border-radius:12px;background:#0a1511}.team-row strong,.notification-row strong{display:block;font-size:13px}.team-row small,.notification-row small{display:block;color:var(--muted);line-height:1.5;margin-top:4px}.notification-row.unread{border-color:#557c67;background:#10231b}.invitation-secret{margin-top:16px;padding:14px;border:1px solid #6b5627;border-radius:12px;background:#2d2412;color:#ffe1a8;font:12px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}.invitation-secret strong{display:block;margin-bottom:7px;font-family:Inter,ui-sans-serif,system-ui}.read-button{white-space:nowrap}@media(max-width:720px){.team-row,.notification-row{grid-template-columns:1fr}}
"""


_JS = r"""
(() => {
  'use strict';
  const sessionKey = 'chosenbbh.session';
  const byId = (id) => document.getElementById(id);
  let token = sessionStorage.getItem(sessionKey) || '';
  let authorizedTargets = [];
  let ownedWebSchedules = [];
  let probeWorkerOnline = false;
  let currentUser = null;
  let canManageTeam = false;
  let sourceProjects = [];
  let sourceSecurityJobs = [];
  let sourceWorkerOnline = false;

  const escapeText = (value) => value == null ? '—' : String(value);
  const countState = (group, state) => group && Number(group[state] || 0);
  const totalStates = (group) => group ? Object.values(group).reduce((sum, value) => sum + Number(value || 0), 0) : 0;
  const shortId = (value) => value ? String(value).slice(0, 8) : '—';
  const when = (value) => value ? new Date(Number(value) * 1000).toLocaleString() : '—';

  function notify(message, error = false) {
    const notice = byId('notice');
    notice.textContent = message;
    notice.classList.toggle('error', error);
    notice.classList.remove('hidden');
    window.setTimeout(() => notice.classList.add('hidden'), 6000);
  }

  async function request(path, options = {}) {
    const headers = Object.assign({'Content-Type': 'application/json'}, options.headers || {});
    if (token) headers.Authorization = `Bearer ${token}`;
    const response = await fetch(path, Object.assign({}, options, {headers}));
    if (response.status === 401) {
      token = '';
      sessionStorage.removeItem(sessionKey);
      showLogin();
      throw new Error('Sign in required');
    }
    if (!response.ok) {
      let message = `Request failed (${response.status})`;
      try { const body = await response.json(); message = body.detail || message; } catch (_) {}
      throw new Error(typeof message === 'string' ? message : 'Request failed');
    }
    return response.status === 204 ? null : response.json();
  }

  function showLogin() {
    byId('connection-text').textContent = 'Sign in required';
    document.querySelector('.connection').classList.remove('online');
    byId('start-private-test').disabled = true;
    const dialog = byId('login-dialog');
    if (!dialog.open) dialog.showModal();
  }

  function renderWorkers(dashboard) {
    const web = dashboard.owned_web_probe || {};
    const workers = [
      ['Probe worker', web.worker],
      ['Proof worker', web.recheck_worker],
      ['Source worker', dashboard.source_security && dashboard.source_security.worker
        || dashboard.health && dashboard.health.process_activity && dashboard.health.process_activity.processes && dashboard.health.process_activity.processes.source_security_worker],
      ['Source proof worker', dashboard.source_security && dashboard.source_security.recheck_worker
        || dashboard.health && dashboard.health.process_activity && dashboard.health.process_activity.processes && dashboard.health.process_activity.processes.source_security_recheck_worker],
      ['Research worker', dashboard.health && dashboard.health.process_activity && dashboard.health.process_activity.processes && dashboard.health.process_activity.processes.research_worker]
    ];
    const container = byId('worker-list');
    container.replaceChildren();
    workers.forEach(([label, value]) => {
      const status = value && (value.status || value.state) || 'not observed';
      const row = document.createElement('div'); row.className = 'status-row';
      const name = document.createElement('span'); name.textContent = label;
      const meta = document.createElement('span');
      const dot = document.createElement('i'); dot.className = `status-indicator ${status === 'recently_observed' || status === 'running' ? 'good' : ''}`;
      const text = document.createElement('small'); text.textContent = escapeText(status).replaceAll('_', ' ');
      meta.append(dot, document.createTextNode(' '), text); row.append(name, meta); container.append(row);
    });
  }

  function renderScans(scans) {
    const rows = Array.isArray(scans) ? scans : (scans && scans.jobs) || [];
    byId('scan-count').textContent = `${rows.length} job${rows.length === 1 ? '' : 's'}`;
    const body = byId('scan-rows'); body.replaceChildren();
    if (!rows.length) {
      const tr = document.createElement('tr'); const td = document.createElement('td');
      td.colSpan = 4; td.className = 'empty'; td.textContent = 'No private scan has been recorded.';
      tr.append(td); body.append(tr); return;
    }
    rows.slice(0, 12).forEach((job) => {
      const tr = document.createElement('tr');
      const id = document.createElement('td'); id.textContent = shortId(job.id);
      const statusCell = document.createElement('td'); const status = document.createElement('span');
      status.className = `state ${job.state || ''}`; status.textContent = escapeText(job.state); statusCell.append(status);
      const tools = document.createElement('td'); tools.textContent = Array.isArray(job.tools) ? job.tools.join(', ') || 'built-in' : 'built-in';
      const started = document.createElement('td'); started.textContent = when(job.created_at);
      tr.append(id, statusCell, tools, started); body.append(tr);
    });
  }

  function scanRows(scans) {
    return Array.isArray(scans) ? scans : (scans && scans.jobs) || [];
  }

  function renderFindings(scans) {
    const container = byId('finding-list'); container.replaceChildren();
    const candidates = [];
    scanRows(scans).forEach((job) => {
      const findings = job && job.result && Array.isArray(job.result.findings) ? job.result.findings : [];
      const observations = job && job.recheck && job.recheck.result && Array.isArray(job.recheck.result.observations)
        ? job.recheck.result.observations : [];
      findings.forEach((finding, index) => candidates.push({job, finding, proof: observations[index] || null}));
    });
    if (!candidates.length) {
      const empty = document.createElement('div'); empty.className = 'empty';
      empty.textContent = 'No candidate signals are recorded in completed scans.'; container.append(empty); return;
    }
    candidates.forEach(({job, finding, proof}, index) => {
      const card = document.createElement('article'); card.className = 'finding-card';
      const head = document.createElement('div'); head.className = 'finding-head';
      const heading = document.createElement('div');
      const eyebrow = document.createElement('span'); eyebrow.className = 'eyebrow'; eyebrow.textContent = `Candidate ${index + 1} · job ${shortId(job.id)}`;
      const title = document.createElement('h3'); title.textContent = escapeText(finding.kind).replaceAll('_', ' ');
      heading.append(eyebrow, title);
      const scanner = document.createElement('span'); scanner.className = 'state queued';
      scanner.textContent = `scanner: ${escapeText(finding.status || 'suspected')}`; head.append(heading, scanner); card.append(head);
      const location = document.createElement('p');
      location.textContent = `${job.origin || 'Unknown origin'}${finding.path || '/'}${finding.parameter ? ` · parameter ${finding.parameter}` : ''}`;
      card.append(location);
      const meta = document.createElement('div'); meta.className = 'finding-meta';
      const classification = document.createElement('span'); classification.className = 'pill classification';
      classification.textContent = 'candidate signal · not a verified vulnerability';
      const scope = document.createElement('span'); scope.className = 'pill'; scope.textContent = 'exact authorized origin';
      meta.append(classification, scope); card.append(meta);
      const proofBox = document.createElement('div'); proofBox.className = 'proof-box';
      const proofTitle = document.createElement('strong');
      proofTitle.textContent = proof ? `Independent recheck: ${escapeText(proof.state).replaceAll('_', ' ')}`
        : `Independent recheck: ${job.recheck ? escapeText(job.recheck.state).replaceAll('_', ' ') : 'not started'}`;
      const proofNote = document.createElement('small');
      proofNote.textContent = proof ? 'The separate proof worker recorded this reproduction result. Human impact and program-scope review are still required.'
        : 'No saved reproduction observation is available for this candidate yet.';
      proofBox.append(proofTitle, proofNote); card.append(proofBox); container.append(card);
    });
  }

  function renderReports(scans) {
    const container = byId('report-list'); container.replaceChildren();
    const completed = scanRows(scans).filter((job) => job && job.state === 'succeeded' && job.result);
    if (!completed.length) {
      const empty = document.createElement('div'); empty.className = 'empty';
      empty.textContent = 'A report becomes available after an authorized scan completes.'; container.append(empty); return;
    }
    completed.forEach((job) => {
      const card = document.createElement('article'); card.className = 'report-card';
      const head = document.createElement('div'); head.className = 'report-head';
      const heading = document.createElement('div'); const eyebrow = document.createElement('span'); eyebrow.className = 'eyebrow'; eyebrow.textContent = `Assessment ${shortId(job.id)}`;
      const title = document.createElement('h3'); title.textContent = job.origin || 'Owned target assessment'; heading.append(eyebrow, title);
      const proof = document.createElement('span'); proof.className = `state ${job.recheck && job.recheck.state === 'succeeded' ? 'succeeded' : 'queued'}`;
      proof.textContent = `proof: ${job.recheck ? job.recheck.state : 'not started'}`; head.append(heading, proof); card.append(head);
      const summary = document.createElement('p'); const count = Array.isArray(job.result.findings) ? job.result.findings.length : 0;
      const assets = Array.isArray(job.result.assets) ? job.result.assets.length : 0;
      const apiEndpoints = Array.isArray(job.result.api_endpoints) ? job.result.api_endpoints.length : 0;
      const service = job.result.service || {};
      const exactService = service.reachable ? `${service.application_protocol || 'web'} on TCP ${service.port || '—'}` : 'service not reached';
      summary.textContent = `${count} candidate signal${count === 1 ? '' : 's'} · ${assets} page/asset${assets === 1 ? '' : 's'} · ${apiEndpoints} JSON API endpoint${apiEndpoints === 1 ? '' : 's'} · ${exactService} · ${Number(job.result.requests || 0)} requests · completed ${when(job.finished_at)}`; card.append(summary);
      const meta = document.createElement('div'); meta.className = 'report-meta';
      ['Evidence hashes included', 'Authorization not implied', 'Markdown'].forEach((text) => { const pill = document.createElement('span'); pill.className = 'pill'; pill.textContent = text; meta.append(pill); });
      card.append(meta);
      const actions = document.createElement('div'); actions.className = 'report-actions';
      const download = document.createElement('button'); download.className = 'secondary-button'; download.dataset.reportJob = job.id; download.textContent = 'Download report';
      actions.append(download); card.append(actions); container.append(card);
    });
  }

  function renderSourceProjects() {
    byId('source-project-count').textContent = `${sourceProjects.length} project${sourceProjects.length === 1 ? '' : 's'}`;
    const container = byId('source-project-list'); container.replaceChildren();
    if (!sourceProjects.length) {
      const empty = document.createElement('div'); empty.className = 'empty';
      empty.textContent = 'No authorized source folder has been registered.'; container.append(empty); return;
    }
    sourceProjects.forEach((project) => {
      const latest = sourceSecurityJobs.find((job) => job.project_id === project.id);
      const card = document.createElement('div'); card.className = 'target-card';
      const details = document.createElement('div');
      const title = document.createElement('h4'); title.textContent = project.label;
      const path = document.createElement('p'); path.textContent = project.relative_path;
      const meta = document.createElement('div'); meta.className = 'target-meta';
      const state = document.createElement('span'); state.className = `state ${project.active ? 'succeeded' : 'failed'}`;
      state.textContent = project.active ? 'authorized · read only' : 'revoked'; meta.append(state);
      if (latest) {
        const recent = document.createElement('span'); recent.className = `state ${latest.state || ''}`;
        recent.textContent = `latest: ${escapeText(latest.state).replaceAll('_', ' ')}`; meta.append(recent);
      }
      details.append(title, path, meta);
      const actions = document.createElement('div'); actions.className = 'target-actions';
      if (!canManageTeam) {
        const viewOnly = document.createElement('span'); viewOnly.className = 'pill'; viewOnly.textContent = 'owner controls execution'; actions.append(viewOnly);
      } else {
        const run = document.createElement('button'); run.className = 'secondary-button'; run.dataset.runSourceProject = project.id;
        run.textContent = 'Run source check'; run.disabled = !project.active || !sourceWorkerOnline;
        const revoke = document.createElement('button'); revoke.className = 'secondary-button danger-button'; revoke.dataset.revokeSourceProject = project.id;
        revoke.textContent = 'Revoke'; revoke.disabled = !project.active;
        actions.append(run, revoke);
      }
      card.append(details, actions); container.append(card);
    });
  }

  function renderSourceFindings() {
    const container = byId('source-finding-list'); container.replaceChildren();
    const candidates = [];
    sourceSecurityJobs.forEach((job) => {
      const findings = job && job.result && Array.isArray(job.result.findings) ? job.result.findings : [];
      const observations = job && job.recheck && job.recheck.result && Array.isArray(job.recheck.result.observations)
        ? job.recheck.result.observations : [];
      const proofById = new Map(observations.filter((item) => item && item.finding_id).map((item) => [item.finding_id, item]));
      findings.forEach((finding) => candidates.push({job, finding, proof: proofById.get(finding.id) || null}));
    });
    if (!candidates.length) {
      const empty = document.createElement('div'); empty.className = 'empty';
      empty.textContent = 'No source-security signals are recorded in completed checks.'; container.append(empty); return;
    }
    candidates.forEach(({job, finding, proof}, index) => {
      const card = document.createElement('article'); card.className = 'finding-card';
      const head = document.createElement('div'); head.className = 'finding-head';
      const heading = document.createElement('div');
      const eyebrow = document.createElement('span'); eyebrow.className = 'eyebrow';
      eyebrow.textContent = `${escapeText(finding.category)} candidate ${index + 1} · ${shortId(job.id)}`;
      const title = document.createElement('h3'); title.textContent = escapeText(finding.rule_id).replaceAll('_', ' ');
      heading.append(eyebrow, title);
      const scanner = document.createElement('span'); scanner.className = 'state queued';
      scanner.textContent = escapeText(finding.tool || 'built-in'); head.append(heading, scanner); card.append(head);
      const location = document.createElement('p');
      location.textContent = `${job.label || 'Source project'} · ${finding.path || 'unknown'}:${finding.line || '—'} · ${finding.message || 'Review required'}`;
      card.append(location);
      const meta = document.createElement('div'); meta.className = 'finding-meta';
      const classification = document.createElement('span'); classification.className = 'pill classification';
      classification.textContent = 'candidate signal · not a verified vulnerability';
      const boundary = document.createElement('span'); boundary.className = 'pill'; boundary.textContent = 'redacted evidence';
      meta.append(classification, boundary); card.append(meta);
      const proofBox = document.createElement('div'); proofBox.className = 'proof-box';
      const proofTitle = document.createElement('strong');
      proofTitle.textContent = proof ? `Independent rerun: ${escapeText(proof.state).replaceAll('_', ' ')}`
        : `Independent rerun: ${job.recheck ? escapeText(job.recheck.state).replaceAll('_', ' ') : 'not started'}`;
      const proofNote = document.createElement('small');
      proofNote.textContent = proof ? 'A separate isolated worker reran the source checks and recorded this signal state.'
        : 'No saved independent rerun observation is available yet.';
      proofBox.append(proofTitle, proofNote); card.append(proofBox); container.append(card);
    });
  }

  function renderSourceReports() {
    const container = byId('source-report-list'); container.replaceChildren();
    const completed = sourceSecurityJobs.filter((job) => job && job.state === 'succeeded' && job.result);
    if (!completed.length) {
      const empty = document.createElement('div'); empty.className = 'empty';
      empty.textContent = 'A source report becomes available after an authorized offline check completes.'; container.append(empty); return;
    }
    completed.forEach((job) => {
      const card = document.createElement('article'); card.className = 'report-card';
      const head = document.createElement('div'); head.className = 'report-head';
      const heading = document.createElement('div');
      const eyebrow = document.createElement('span'); eyebrow.className = 'eyebrow'; eyebrow.textContent = `Source assessment ${shortId(job.id)}`;
      const title = document.createElement('h3'); title.textContent = job.label || job.relative_path || 'Source project'; heading.append(eyebrow, title);
      const proof = document.createElement('span'); proof.className = `state ${job.recheck && job.recheck.state === 'succeeded' ? 'succeeded' : 'queued'}`;
      proof.textContent = `proof: ${job.recheck ? job.recheck.state : 'not started'}`; head.append(heading, proof); card.append(head);
      const summary = document.createElement('p'); const count = Array.isArray(job.result.findings) ? job.result.findings.length : 0;
      summary.textContent = `${count} candidate signal${count === 1 ? '' : 's'} · read-only offline capture · completed ${when(job.finished_at)}`; card.append(summary);
      const meta = document.createElement('div'); meta.className = 'report-meta';
      ['Source manifest bound', 'Evidence redacted', 'No submission permission'].forEach((text) => {
        const pill = document.createElement('span'); pill.className = 'pill'; pill.textContent = text; meta.append(pill);
      });
      card.append(meta);
      const actions = document.createElement('div'); actions.className = 'report-actions';
      const download = document.createElement('button'); download.className = 'secondary-button'; download.dataset.sourceReportJob = job.id; download.textContent = 'Download source report';
      actions.append(download); card.append(actions); container.append(card);
    });
  }

  function normalizeTools(payload) {
    if (Array.isArray(payload)) return payload;
    if (!payload || typeof payload !== 'object') return [];
    if (Array.isArray(payload.tools)) return payload.tools;
    return Object.entries(payload).filter(([, value]) => value && typeof value === 'object')
      .map(([name, value]) => Object.assign({name}, value));
  }

  function renderTools(payload) {
    const tools = normalizeTools(payload);
    const container = byId('tool-list'); container.replaceChildren();
    if (!tools.length) { const empty = document.createElement('div'); empty.className = 'empty'; empty.textContent = 'No installed tool inventory was reported.'; container.append(empty); return; }
    tools.slice(0, 18).forEach((tool) => {
      const card = document.createElement('div'); card.className = 'tool';
      const name = document.createElement('strong'); name.textContent = tool.name || tool.tool || 'Tool';
      const detail = document.createElement('small');
      detail.textContent = (tool.status || tool.execution_state || tool.availability || (tool.installed ? 'installed' : 'reported capability'))
        .toString().toLowerCase().replaceAll('_', ' ');
      card.append(name, detail); container.append(card);
    });
  }

  function renderOverview(dashboard) {
    const web = dashboard.owned_web_probe || {};
    const latest = web.latest || {};
    const probeJobs = web.jobs || {};
    const proofJobs = web.rechecks || {};
    const sourceActive = sourceSecurityJobs.filter((job) => job && (job.state === 'running' || job.state === 'queued')).length;
    const sourceFindings = sourceSecurityJobs.reduce((total, job) => total +
      (job && job.result && Array.isArray(job.result.findings) ? job.result.findings.length : 0), 0);
    const sourceProofs = sourceSecurityJobs.filter((job) => job && job.recheck).length;
    const active = Number(dashboard.active_investigations || 0) + countState(probeJobs, 'running') + countState(probeJobs, 'queued') + sourceActive;
    const probeWorker = web.worker && web.worker.status;
    probeWorkerOnline = probeWorker === 'recently_observed';
    const processes = dashboard.health && dashboard.health.process_activity
      && dashboard.health.process_activity.processes || {};
    const sourceStatus = dashboard.source_security && dashboard.source_security.worker
      && dashboard.source_security.worker.status
      || processes.source_security_worker && processes.source_security_worker.status;
    sourceWorkerOnline = sourceStatus === 'recently_observed';
    byId('metric-engine').textContent = probeWorker === 'recently_observed' ? 'Online' : 'Needs attention';
    byId('metric-engine-note').textContent = probeWorker === 'recently_observed' ? 'Probe worker observed' : 'Worker not recently observed';
    byId('start-private-test').disabled = !canManageTeam || !probeWorkerOnline || !authorizedTargets.some((target) => target.active && target.execution_supported);
    byId('metric-active').textContent = escapeText(active);
    byId('metric-findings').textContent = escapeText(Number(dashboard.suspected_findings || 0) + sourceFindings);
    byId('metric-proof').textContent = escapeText(totalStates(proofJobs) + sourceProofs);
    if (latest.id && !Array.isArray(latest.tools)) latest.tools = [];
    renderWorkers(dashboard);
  }

  function renderTargets(payload) {
    authorizedTargets = Array.isArray(payload) ? payload : [];
    byId('target-count').textContent = `${authorizedTargets.length} target${authorizedTargets.length === 1 ? '' : 's'}`;
    const container = byId('target-list'); container.replaceChildren();
    if (!authorizedTargets.length) {
      const empty = document.createElement('div'); empty.className = 'empty';
      empty.textContent = 'No authorized target has been registered yet.'; container.append(empty); return;
    }
    authorizedTargets.forEach((target) => {
      const schedule = ownedWebSchedules.find((item) => item.target_id === target.id && item.enabled);
      const card = document.createElement('div'); card.className = 'target-card';
      const details = document.createElement('div');
      const title = document.createElement('h4'); title.textContent = target.label;
      const origin = document.createElement('p'); origin.textContent = target.origin;
      const meta = document.createElement('div'); meta.className = 'target-meta';
      const state = document.createElement('span'); state.className = `state ${target.active ? 'succeeded' : 'failed'}`;
      state.textContent = target.active ? target.authorization_state.replaceAll('_', ' ') : 'revoked';
      const kind = document.createElement('span'); kind.className = 'pill'; kind.textContent = target.kind.replaceAll('_', ' ');
      meta.append(state, kind);
      if (schedule) { const next = document.createElement('span'); next.className = 'pill'; next.textContent = `monitoring · next ${when(schedule.next_run_at)}`; meta.append(next); }
      details.append(title, origin, meta);
      const actions = document.createElement('div'); actions.className = 'target-actions';
      if (!canManageTeam) {
        const viewOnly = document.createElement('span'); viewOnly.className = 'pill'; viewOnly.textContent = 'owner controls execution';
        actions.append(viewOnly); card.append(details, actions); container.append(card); return;
      }
      const run = document.createElement('button'); run.className = 'secondary-button'; run.dataset.runTarget = target.id;
      run.textContent = 'Run test'; run.disabled = !target.active || !target.execution_supported || !probeWorkerOnline;
      const revoke = document.createElement('button'); revoke.className = 'secondary-button danger-button'; revoke.dataset.revokeTarget = target.id;
      revoke.textContent = 'Revoke'; revoke.disabled = !target.active;
      actions.append(run);
      if (schedule) {
        const stop = document.createElement('button'); stop.className = 'secondary-button'; stop.dataset.disableSchedule = schedule.id; stop.textContent = 'Stop monitoring';
        actions.append(stop);
      } else {
        const interval = document.createElement('select'); interval.className = 'schedule-select'; interval.dataset.scheduleInterval = target.id;
        [[3600, 'Hourly'], [21600, 'Every 6 hours'], [86400, 'Daily'], [604800, 'Weekly']].forEach(([value, label]) => {
          const option = document.createElement('option'); option.value = String(value); option.textContent = label; if (value === 86400) option.selected = true; interval.append(option);
        });
        interval.disabled = !target.active || !target.execution_supported;
        const monitor = document.createElement('button'); monitor.className = 'secondary-button'; monitor.dataset.scheduleTarget = target.id; monitor.textContent = 'Start monitoring'; monitor.disabled = interval.disabled;
        actions.append(interval, monitor);
      }
      actions.append(revoke); card.append(details, actions); container.append(card);
    });
  }

  function renderPlatforms(payload) {
    const platforms = payload && Array.isArray(payload.platforms) ? payload.platforms : [];
    const container = byId('platform-list'); container.replaceChildren();
    if (!platforms.length) {
      const empty = document.createElement('div'); empty.className = 'empty';
      empty.textContent = 'No supported platform connection state was reported.'; container.append(empty); return;
    }
    platforms.forEach((platform) => {
      const card = document.createElement('article'); card.className = 'platform-card';
      const head = document.createElement('div'); head.className = 'platform-head';
      const heading = document.createElement('div'); const eyebrow = document.createElement('span'); eyebrow.className = 'eyebrow'; eyebrow.textContent = 'Bug-bounty platform';
      const title = document.createElement('h3'); title.textContent = platform.label; heading.append(eyebrow, title);
      const state = document.createElement('span'); state.className = `state ${platform.connection_state === 'setup_open' ? 'queued' : ''}`;
      state.textContent = platform.connection_state.replaceAll('_', ' '); head.append(heading, state); card.append(head);
      const explanation = document.createElement('p');
      explanation.textContent = platform.setup && platform.setup.required_action
        ? platform.setup.required_action
        : 'No current account connection has been verified. Start setup to record the next private action.';
      card.append(explanation);
      const readers = document.createElement('div'); readers.className = 'reader-list';
      (platform.readers || []).forEach((reader) => {
        const row = document.createElement('div'); row.className = 'reader';
        const name = document.createElement('span'); name.textContent = reader.operation.replaceAll('_', ' ');
        const value = document.createElement('strong'); value.textContent = reader.state.replaceAll('_', ' ');
        row.append(name, value); readers.append(row);
      });
      card.append(readers);
      const actions = document.createElement('div'); actions.className = 'platform-actions';
      if (!canManageTeam) {
        const viewOnly = document.createElement('span'); viewOnly.className = 'pill'; viewOnly.textContent = 'owner manages setup';
        actions.append(viewOnly); card.append(actions); container.append(card); return;
      }
      const button = document.createElement('button'); button.className = 'secondary-button';
      if (!platform.setup) {
        button.textContent = 'Start setup'; button.dataset.setupPlatform = platform.platform;
      } else {
        const resume = platform.setup.status === 'deferred';
        button.textContent = resume ? 'Resume setup' : 'Defer setup';
        button.dataset.setupAction = platform.setup.id;
        button.dataset.setupStatus = resume ? 'open' : 'deferred';
      }
      actions.append(button); card.append(actions); container.append(card);
    });
  }

  function renderTeam(payload) {
    const members = payload && Array.isArray(payload.members) ? payload.members : [];
    const invitations = payload && Array.isArray(payload.invitations) ? payload.invitations : [];
    canManageTeam = Boolean(payload && payload.can_manage);
    byId('target-create-panel').classList.toggle('hidden', !canManageTeam);
    byId('source-create-panel').classList.toggle('hidden', !canManageTeam);
    byId('team-invite-panel').classList.toggle('hidden', !canManageTeam);
    byId('member-count').textContent = `${members.length} ${members.length === 1 ? 'person' : 'people'}`;
    const container = byId('team-members'); container.replaceChildren();
    members.forEach((member) => {
      const row = document.createElement('div'); row.className = 'team-row';
      const details = document.createElement('div'); const name = document.createElement('strong'); name.textContent = member.email;
      const note = document.createElement('small'); note.textContent = `${member.membership || member.role} · ${member.active ? 'active' : 'inactive'}`;
      details.append(name, note); const state = document.createElement('span'); state.className = `state ${member.active ? 'succeeded' : 'failed'}`; state.textContent = member.role;
      row.append(details, state); container.append(row);
    });
    invitations.filter((invitation) => invitation.status !== 'accepted').forEach((invitation) => {
      const row = document.createElement('div'); row.className = 'team-row';
      const details = document.createElement('div'); const name = document.createElement('strong'); name.textContent = invitation.email;
      const note = document.createElement('small'); note.textContent = `${invitation.role} invitation · expires ${when(invitation.expires_at)}`;
      details.append(name, note); const state = document.createElement('span'); state.className = `state ${invitation.status === 'pending' ? 'queued' : 'failed'}`; state.textContent = invitation.status;
      row.append(details, state); container.append(row);
    });
    if (!members.length && !invitations.length) {
      const empty = document.createElement('div'); empty.className = 'empty'; empty.textContent = 'No team membership is available.'; container.append(empty);
    }
  }

  function renderNotifications(payload) {
    const items = payload && Array.isArray(payload.items) ? payload.items : [];
    byId('notification-count').textContent = `${Number(payload && payload.unread || 0)} unread`;
    const container = byId('team-notifications'); container.replaceChildren();
    if (!items.length) {
      const empty = document.createElement('div'); empty.className = 'empty'; empty.textContent = 'No operational updates yet.'; container.append(empty); return;
    }
    items.forEach((item) => {
      const row = document.createElement('div'); row.className = `notification-row ${item.read ? '' : 'unread'}`;
      const details = document.createElement('div'); const title = document.createElement('strong'); title.textContent = item.title;
      const note = document.createElement('small'); note.textContent = `${item.body} · ${when(item.created_at)}`;
      details.append(title, note); row.append(details);
      if (!item.read) {
        const button = document.createElement('button'); button.className = 'secondary-button read-button'; button.dataset.readNotification = item.id; button.textContent = 'Mark read'; row.append(button);
      } else {
        const state = document.createElement('span'); state.className = 'pill'; state.textContent = 'read'; row.append(state);
      }
      container.append(row);
    });
  }

  async function load() {
    if (!token) { showLogin(); return; }
    byId('refresh').disabled = true;
    let me;
    try { me = await request('/me'); }
    catch (error) { byId('refresh').disabled = false; notify(error.message, true); return; }
    currentUser = me;
    const workspacePath = me.role === 'owner' ? '/dashboard' : '/team-workspace';
    const results = await Promise.allSettled([
      request(workspacePath), request('/tool-capabilities'),
      request('/owned-web-probe-jobs'), request('/authorized-targets'),
      request('/owned-web-schedules'), request('/platform-connections'),
      request('/team'), request('/team-notifications'),
      request('/source-projects'), request('/source-security-jobs')
    ]);
    byId('refresh').disabled = false;
    const failed = results.find((item) => item.status === 'rejected');
    if (failed) { notify(failed.reason.message || 'Could not load the dashboard', true); return; }
    const [dashboard, tools, scans, targets, schedules, platforms, team,
      notifications, projects, sourceJobs] = results.map((item) => item.value);
    renderTeam(team);
    byId('identity').textContent = `${me.email || 'User'} · ${me.role || 'user'}`;
    byId('identity').classList.remove('hidden'); byId('logout').classList.remove('hidden');
    byId('connection-text').textContent = 'Connected'; document.querySelector('.connection').classList.add('online');
    authorizedTargets = Array.isArray(targets) ? targets : [];
    ownedWebSchedules = Array.isArray(schedules) ? schedules : [];
    sourceProjects = Array.isArray(projects) ? projects : [];
    sourceSecurityJobs = Array.isArray(sourceJobs) ? sourceJobs : [];
    renderOverview(dashboard); renderTargets(targets); renderPlatforms(platforms);
    renderTools(tools); renderScans(scans); renderFindings(scans); renderReports(scans);
    renderSourceProjects(); renderSourceFindings(); renderSourceReports();
    renderNotifications(notifications);
  }

  byId('login-form').addEventListener('submit', async (event) => {
    event.preventDefault(); byId('login-error').textContent = '';
    const payload = {email: byId('email').value, password: byId('password').value};
    const otp = byId('otp').value.trim(); if (otp) payload.otp = otp;
    try {
      const result = await request('/auth/login', {method: 'POST', body: JSON.stringify(payload)});
      token = result.access_token; sessionStorage.setItem(sessionKey, token);
      byId('password').value = ''; byId('otp').value = ''; byId('login-dialog').close(); await load();
    } catch (error) { byId('login-error').textContent = error.message; }
  });
  byId('show-register').addEventListener('click', () => {
    byId('login-dialog').close(); byId('register-error').textContent = '';
    byId('register-dialog').showModal();
  });
  byId('show-login').addEventListener('click', () => {
    byId('register-dialog').close(); showLogin();
  });
  byId('register-form').addEventListener('submit', async (event) => {
    event.preventDefault(); byId('register-error').textContent = '';
    const payload = {invitation: byId('register-invitation').value.trim(),
      email: byId('register-email').value.trim(), password: byId('register-password').value};
    try {
      await request('/auth/register', {method: 'POST', body: JSON.stringify(payload)});
      const result = await request('/auth/login', {method: 'POST', body: JSON.stringify({email: payload.email, password: payload.password})});
      token = result.access_token; sessionStorage.setItem(sessionKey, token);
      event.target.reset(); byId('register-dialog').close(); notify('Team account created.'); await load();
    } catch (error) { byId('register-error').textContent = error.message; }
  });
  byId('logout').addEventListener('click', async () => {
    try { await request('/auth/logout', {method: 'POST', body: '{}'}); } catch (_) {}
    token = ''; sessionStorage.removeItem(sessionKey); showLogin();
  });
  byId('refresh').addEventListener('click', load);
  byId('invite-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const payload = {email: byId('invite-email').value.trim(), role: byId('invite-role').value};
    try {
      const result = await request('/invitations', {method: 'POST', body: JSON.stringify(payload)});
      const secret = byId('invitation-secret'); secret.replaceChildren(); secret.classList.remove('hidden');
      const title = document.createElement('strong'); title.textContent = 'Copy this private invitation token now';
      const value = document.createElement('div'); value.textContent = result.invitation;
      const copy = document.createElement('button'); copy.className = 'secondary-button'; copy.type = 'button'; copy.dataset.copyInvitation = result.invitation; copy.textContent = 'Copy token';
      secret.append(title, value, copy); event.target.reset(); notify('Invitation created.'); await load();
    } catch (error) { notify(error.message, true); }
  });
  byId('invitation-secret').addEventListener('click', async (event) => {
    const value = event.target.dataset && event.target.dataset.copyInvitation;
    if (!value) return;
    try { await navigator.clipboard.writeText(value); notify('Invitation token copied.'); }
    catch (_) { notify('Copy is unavailable; select the token shown above.', true); }
  });
  byId('team-notifications').addEventListener('click', async (event) => {
    const identifier = event.target.dataset && event.target.dataset.readNotification;
    if (!identifier) return;
    event.target.disabled = true;
    try { await request(`/team-notifications/${encodeURIComponent(identifier)}/read`, {method: 'POST', body: '{}'}); await load(); }
    catch (error) { notify(error.message, true); event.target.disabled = false; }
  });
  byId('target-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const payload = {label: byId('target-label').value, origin: byId('target-origin').value,
      authorization_reference: byId('target-authorization').value};
    try {
      await request('/authorized-targets/private', {method: 'POST', body: JSON.stringify(payload)});
      event.target.reset(); notify('Authorized private target saved.'); await load();
    } catch (error) { notify(error.message, true); }
  });
  byId('source-project-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const payload = {label: byId('source-project-label').value,
      relative_path: byId('source-project-path').value,
      authorization_reference: byId('source-project-authorization').value};
    try {
      await request('/source-projects', {method: 'POST', body: JSON.stringify(payload)});
      event.target.reset(); notify('Authorized source folder saved.'); await load();
    } catch (error) { notify(error.message, true); }
  });
  byId('source-project-list').addEventListener('click', async (event) => {
    const runId = event.target.dataset && event.target.dataset.runSourceProject;
    const revokeId = event.target.dataset && event.target.dataset.revokeSourceProject;
    if (!runId && !revokeId) return;
    event.target.disabled = true;
    try {
      if (runId) {
        const result = await request('/source-security-jobs', {method: 'POST', body: JSON.stringify({project_id: runId})});
        notify(`Offline source check queued: ${shortId(result.job_id)}`);
      } else {
        await request(`/source-projects/${encodeURIComponent(revokeId)}/revoke`, {method: 'POST', body: '{}'});
        notify('Source project authorization revoked.');
      }
      await load();
    } catch (error) { notify(error.message, true); event.target.disabled = false; }
  });
  byId('target-list').addEventListener('click', async (event) => {
    const runId = event.target.dataset && event.target.dataset.runTarget;
    const revokeId = event.target.dataset && event.target.dataset.revokeTarget;
    const scheduleTarget = event.target.dataset && event.target.dataset.scheduleTarget;
    const disableSchedule = event.target.dataset && event.target.dataset.disableSchedule;
    if (!runId && !revokeId && !scheduleTarget && !disableSchedule) return;
    event.target.disabled = true;
    try {
      if (runId) {
        const result = await request('/owned-web-probe-jobs', {method: 'POST', body: JSON.stringify({target_id: runId})});
        notify(`Authorized test queued: ${shortId(result.job_id)}`);
      } else if (revokeId) {
        await request(`/authorized-targets/${encodeURIComponent(revokeId)}/revoke`, {method: 'POST', body: '{}'});
        notify('Target authorization revoked.');
      } else if (scheduleTarget) {
        const selector = document.querySelector(`[data-schedule-interval="${CSS.escape(scheduleTarget)}"]`);
        const seconds = Number(selector && selector.value);
        await request('/owned-web-schedules', {method: 'POST', body: JSON.stringify({target_id: scheduleTarget, interval_seconds: seconds})});
        notify('Monitoring schedule enabled for this exact target.');
      } else {
        await request(`/owned-web-schedules/${encodeURIComponent(disableSchedule)}/disable`, {method: 'POST', body: '{}'});
        notify('Monitoring schedule disabled.');
      }
      await load();
    } catch (error) { notify(error.message, true); event.target.disabled = false; }
  });
  byId('platform-list').addEventListener('click', async (event) => {
    const platform = event.target.dataset && event.target.dataset.setupPlatform;
    const action = event.target.dataset && event.target.dataset.setupAction;
    const status = event.target.dataset && event.target.dataset.setupStatus;
    if (!platform && !action) return;
    event.target.disabled = true;
    try {
      if (platform) {
        await request(`/platform-connections/${encodeURIComponent(platform)}/setup`, {method: 'POST', body: '{}'});
        notify('Private platform setup task created. No testing was started.');
      } else {
        await request(`/actions/${encodeURIComponent(action)}/setup-status`, {method: 'POST', body: JSON.stringify({status})});
        notify(status === 'open' ? 'Platform setup resumed.' : 'Platform setup deferred.');
      }
      await load();
    } catch (error) { notify(error.message, true); event.target.disabled = false; }
  });
  byId('report-list').addEventListener('click', async (event) => {
    const jobId = event.target.dataset && event.target.dataset.reportJob;
    if (!jobId) return;
    event.target.disabled = true;
    try {
      const response = await fetch(`/owned-web-probe-jobs/${encodeURIComponent(jobId)}/report.md`, {
        headers: {Authorization: `Bearer ${token}`}
      });
      if (!response.ok) {
        let message = `Report download failed (${response.status})`;
        try { const body = await response.json(); message = body.detail || message; } catch (_) {}
        throw new Error(message);
      }
      const blob = await response.blob(); const url = URL.createObjectURL(blob);
      const link = document.createElement('a'); link.href = url; link.download = `chosenbbh-report-${jobId}.md`;
      document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
      notify('Evidence-bound report downloaded.');
    } catch (error) { notify(error.message, true); }
    finally { event.target.disabled = false; }
  });
  byId('source-report-list').addEventListener('click', async (event) => {
    const jobId = event.target.dataset && event.target.dataset.sourceReportJob;
    if (!jobId) return;
    event.target.disabled = true;
    try {
      const response = await fetch(`/source-security-jobs/${encodeURIComponent(jobId)}/report.md`, {
        headers: {Authorization: `Bearer ${token}`}
      });
      if (!response.ok) {
        let message = `Source report download failed (${response.status})`;
        try { const body = await response.json(); message = body.detail || message; } catch (_) {}
        throw new Error(message);
      }
      const blob = await response.blob(); const url = URL.createObjectURL(blob);
      const link = document.createElement('a'); link.href = url; link.download = `chosenbbh-source-report-${jobId}.md`;
      document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
      notify('Evidence-bound source report downloaded.');
    } catch (error) { notify(error.message, true); }
    finally { event.target.disabled = false; }
  });
  byId('start-private-test').addEventListener('click', async () => {
    byId('start-private-test').disabled = true;
    const target = authorizedTargets.find((item) => item.active && item.execution_supported);
    try {
      if (!target) throw new Error('Add an authorized private target first');
      const result = await request('/owned-web-probe-jobs', {method: 'POST', body: JSON.stringify({target_id: target.id})});
      notify(`Private test queued: ${shortId(result.job_id)}`); await load();
    }
    catch (error) { notify(error.message, true); }
    finally { byId('start-private-test').disabled = !canManageTeam || !probeWorkerOnline || !authorizedTargets.some((item) => item.active && item.execution_supported); }
  });
  document.querySelectorAll('.nav-item').forEach((button) => button.addEventListener('click', () => {
    document.querySelectorAll('.nav-item').forEach((item) => item.classList.remove('active'));
    document.querySelectorAll('.view').forEach((view) => view.classList.remove('active'));
    button.classList.add('active'); byId(button.dataset.view).classList.add('active');
    byId('view-title').textContent = button.textContent.replace(/^\d+/, '').trim();
  }));
  load();
})();
"""


def _asset(content: str, media_type: str) -> Response:
    return Response(content, media_type=media_type, headers={
        "Cache-Control": "no-store",
        "Content-Security-Policy": _SECURITY_POLICY,
        "X-Content-Type-Options": "nosniff",
    })


def install_routes(app) -> None:
    @app.get("/", include_in_schema=False)
    def product_root():
        return RedirectResponse("/app", status_code=307)

    @app.get("/app", include_in_schema=False)
    def product_dashboard():
        return HTMLResponse(_HTML, headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": _SECURITY_POLICY,
            "X-Content-Type-Options": "nosniff",
        })

    @app.get("/app/assets/app.css", include_in_schema=False)
    def product_styles():
        return _asset(_CSS + _EXTRA_CSS + _CONNECTION_CSS + _REPORT_CSS + _TEAM_CSS,
                      "text/css")

    @app.get("/app/assets/app.js", include_in_schema=False)
    def product_script():
        return _asset(_JS, "application/javascript")
