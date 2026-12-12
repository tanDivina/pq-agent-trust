<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%%NAME%% | PQ Agent Trust demo supplier</title>
  <meta name="description" content="%%NAME%%: a fictional cacao supplier in the PQ Agent Trust demo. Its agent card is %%TRUST_SHORT%%.">
  <link rel="icon" href="favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="css/base.css">
  <link rel="stylesheet" href="css/assistant.css">
  <style>:root { --brand: %%COLOR%%; }</style>
  <script type="module" src="js/supplier-page.js"></script>
  <script type="module" src="site.js"></script>
</head>
<body class="supplier">
  <header class="topbar">
    <div class="wrap topbar-inner">
      <a class="wordmark" href="./">%%NAME%%</a>
      <nav aria-label="Demo">
        <span class="demo-flag">Fictional demo supplier</span>
        <a href="%%BUYER_URL%%">See all three verdicts</a>
        <a href="https://github.com/tanDivina/pq-agent-trust" rel="noopener">Source</a>
      </nav>
    </div>
  </header>
  <main class="wrap">
    <section class="hero hero-small">
      <p class="eyebrow">Cacao supplier in Cayo Lumen</p>
      <h1>%%NAME%%</h1>
      <p class="lede">%%TAGLINE%% %%STORY%%</p>
    </section>

    <section class="grid-2">
      <article class="panel" aria-labelledby="offer-heading">
        <h2 id="offer-heading">Our signed offer</h2>
        <p class="muted">This offer is signed with the same keys as our agent card, so a buyer agent can check that the price really comes from us.</p>
        <dl class="facts" id="offer-facts"><dt>Status</dt><dd>Loading the offer...</dd></dl>
      </article>
      <article class="panel" aria-labelledby="card-heading">
        <h2 id="card-heading">Our agent card</h2>
        <p class="muted">%%TRUST_LINE%%</p>
        <div id="own-card"><p class="muted">Checking this site's card in your browser...</p></div>
        <p class="muted small">Card: <a href=".well-known/pq-agent-card.json">.well-known/pq-agent-card.json</a> | Manifest: <a href="agent-manifest.json">agent-manifest.json</a></p>
      </article>
    </section>

    <section id="assistant" class="assistant panel" aria-labelledby="assistant-heading">
      <h2 id="assistant-heading">Ask %%NAME%%</h2>
      <p>The assistant answers from our signed offer.</p>
      <p class="assistant-note">Your messages and this page's data go to the LLM provider you choose in the settings below. Nothing here takes payment.</p>
      <p id="assistant-status" role="status">Connecting the assistant. If this message stays, the assistant could not load. The rest of the page still works.</p>
      <div id="agent-app">
        <div data-ns-slot="header"></div>
        <div class="assistant-panels">
          <div data-ns-slot="chat"></div>
          <div data-ns-slot="agents"></div>
        </div>
        <div data-ns-slot="settings"></div>
      </div>
    </section>
  </main>
  <footer class="footer">
    <div class="wrap">
      <p>Part of the <a href="%%BUYER_URL%%">PQ Agent Trust demo</a>, <a href="https://github.com/tanDivina/pq-agent-trust" rel="noopener">open source</a> under Apache-2.0. %%NAME%% is fictional; prices are demo data.</p>
    </div>
  </footer>
</body>
</html>
