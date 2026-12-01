/**
 * Public front page. Every statement describes behaviour the application has today; there are no counts, logos,
 * quotes or claims about customers. The screenshot is the real application running on sample data.
 */

import React from 'react';

const steps = [
  { name: 'Ingest', text: 'Alerts and telemetry from SIEM, EDR, email, cloud and network sources become one format. The raw record and its SHA-256 are kept, and duplicates count as one piece of evidence.' },
  { name: 'Judge the evidence', text: 'Each case gets a verdict: sufficient, limited or insufficient, with the reasons and what evidence would change it. Sources that disagree, or an analyst statement alone, do not make it sufficient.' },
  { name: 'Stress test the findings', text: 'Remove one or two sources and the same rules run again, showing which finding depends on which source and what breaks without it.' },
  { name: 'Approve and report', text: 'Reports for the executive, the responder and the detection engineer. AI drafting is optional and cannot set severity. The multi-source report is released only after the case lead approves that exact result.' },
];

const keeps = [
  'Observed evidence, analyst notes, threat intelligence and AI output are shown separately.',
  'ATT&CK mappings come only from rules backed by the evidence in the case.',
  'The language model is optional. Everything except AI drafting works without it.',
];

export const Landing: React.FC = () => (
  <div className="lp">
    <header className="lp-nav">
      <a className="lp-wordmark" href="/">AISOP</a>
      <nav aria-label="Primary">
        <a href="#how">How it works</a>
        <a href="#keeps">What it keeps</a>
        <a href="https://github.com/mani17S/AISOP">Source code</a>
      </nav>
      <a className="lp-navlink" href="/app">Open the workbench</a>
    </header>

    <main>
      <section className="lp-hero">
        <h1>Know when the evidence is enough, and what each finding rests on.</h1>
        <p className="lp-lede">
          A matched rule is not a conclusion. AISOP checks whether the evidence in a case supports one, shows which
          source each finding depends on, and says what is missing, with the raw record and its hash kept beside every claim.
        </p>
        <div className="lp-actions">
          <a className="btn btn-primary" href="/app">Open the workbench</a>
        </div>
        <figure className="lp-shot">
          <img src="/shots/workspace.png" alt="A case in AISOP showing its evidence verdict, what it rests on, and which source each finding depends on" width="1600" height="1000" />
          <figcaption>A case verdict and its stress test, running on sample data.</figcaption>
        </figure>
      </section>

      <section className="lp-section" id="how" aria-labelledby="how-title">
        <h2 id="how-title">From alert to a conclusion you can defend</h2>
        <ol className="lp-steps">
          {steps.map((s, i) => (
            <li key={s.name}>
              <span className="lp-step-index">{i + 1}</span>
              <h3>{s.name}</h3>
              <p>{s.text}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className="lp-section" id="keeps" aria-labelledby="keeps-title">
        <h2 id="keeps-title">What it keeps, and what it refuses to blur</h2>
        <ul className="lp-keeps">
          {keeps.map((k) => (
            <li key={k}>{k}</li>
          ))}
        </ul>
      </section>

      <section className="lp-section lp-close">
        <h2>See a case file.</h2>
        <a className="btn btn-primary" href="/app">Open the workbench</a>
        <p className="lp-note">This deployment shows sample data only.</p>
      </section>
    </main>

    <footer className="app-footer">
      <span>AISOP</span>
      <a href="/privacy">Privacy</a>
      <a href="/terms">Terms</a>
      <a href="https://github.com/mani17S/AISOP">Source code</a>
    </footer>
  </div>
);
