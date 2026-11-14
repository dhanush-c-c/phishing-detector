import { useMemo } from "react";
import { verdictStyle } from "../theme";
import {
  APP_VERSION,
  coverageUnknown,
  defangUrl,
  downloadJson,
  formatBoolean,
  formatGeneratedAt,
  formatNumber,
  formatScore,
  formatTimestamp,
  formatValue,
  getDecisionThreshold,
  getModelVersion,
  layerStatus,
  partialNoticeFor,
  scoreLabelFor,
} from "../lib/report";
import "./ScanReport.css";

const LAYERS = [
  { key: "url", label: "URL analysis" },
  { key: "behavior", label: "Behavior analysis" },
  { key: "visual", label: "Visual match" },
];

export default function ScanReport({ result, onBack }) {
  const generatedAt = useMemo(() => new Date(), []);
  const v = verdictStyle(result?.verdict);
  const notice = partialNoticeFor(result);
  const coverageMissing = coverageUnknown(result);
  const used = result?.layers_used == null ? null : Number(result.layers_used);
  const partialBadge = Number.isFinite(used) && used < 3;
  const totalLayers = 3;
  const available = result?.layers_available || null;
  const availableCount =
    available && typeof available === "object"
      ? Object.values(available).filter(Boolean).length
      : null;
  const scoreLabel = scoreLabelFor(result);
  const scoreText =
    result?.verdict === "unavailable" || (Number.isFinite(used) && used === 0)
      ? "not available"
      : formatScore(result?.confidence);
  const badgeText = partialBadge
    ? scoreLabel
    : notice
    ? "Partial analysis"
    : null;
  const whitelisted = result?.whitelisted === true;
  const layerErrors =
    result?.layer_errors && typeof result.layer_errors === "object"
      ? Object.entries(result.layer_errors)
      : null;

  return (
    <main className="report-screen">
      <div className="report-toolbar no-print" aria-label="Report actions">
        <button type="button" className="report-button" onClick={onBack}>
          Back
        </button>
        <button
          type="button"
          className="report-button report-button--primary"
          onClick={() => window.print()}
        >
          Print / Save as PDF
        </button>
        <button
          type="button"
          className="report-button"
          onClick={() => downloadJson(result)}
        >
          Download JSON
        </button>
      </div>

      <article className="report-sheet" aria-label="Scan report">
        <header className="report-header report-section">
          <p className="report-kicker">Phishing Website Detector</p>
          <h1>Phishing scan report</h1>
          <p className="report-generated">
            Generated locally on{" "}
            <time
              dateTime={generatedAt.toISOString()}
              data-testid="report-generated-at"
            >
              {formatGeneratedAt(generatedAt)}
            </time>
          </p>
          <dl className="report-meta">
            <div>
              <dt>Model version</dt>
              <dd>{getModelVersion(result)}</dd>
            </div>
            <div>
              <dt>Decision threshold</dt>
              <dd>{getDecisionThreshold(result)}</dd>
            </div>
          </dl>
        </header>

        <section className="report-section" aria-labelledby="report-url-heading">
          <h2 id="report-url-heading">Analyzed URL</h2>
          <p className="report-defanged" data-testid="defanged-url">
            {defangUrl(result?.url)}
          </p>
          <p className="report-hint">
            Defanged for safety. The analyzed URL is shown as text only, not as
            a clickable link.
          </p>
        </section>

        <section
          className="report-section report-verdict"
          style={{ borderLeftColor: v.hex }}
          aria-labelledby="report-verdict-heading"
        >
          <h2 id="report-verdict-heading" className="report-visually-hidden">
            Verdict
          </h2>
          <div className="report-badges">
            <span className="report-verdict-label" style={{ color: v.hex }}>
              {v.label}
            </span>
            {whitelisted && (
              <span className="report-badge">whitelisted domain</span>
            )}
            {badgeText && (
              <span className="report-badge report-badge--warn">
                {badgeText}
              </span>
            )}
          </div>
          <div className="report-score-row">
            <span className="report-score" data-testid="report-score">
              {scoreText}
            </span>
            <span className="report-score-label">
              {partialBadge ? scoreLabel : "composite risk score"}
            </span>
          </div>
          <p className="report-reading">{v.message}</p>
          {notice && (
            <div className="report-notice" role="note">
              <strong>{notice.title}</strong>
              <p>{notice.body}</p>
            </div>
          )}
          {whitelisted && (
            <div className="report-notice report-notice--trust" role="note">
              <strong>Trusted domain</strong>
              <p>
                This domain is on the trusted list. Its URL-layer score was
                clamped downward before fusion.
              </p>
            </div>
          )}
          {coverageMissing && (
            <div className="report-notice" role="note">
              <strong>Coverage not reported</strong>
              <p>
                Analysis coverage was not returned by the API. This report may
                not reflect all three layers.
              </p>
            </div>
          )}
        </section>

        <CoverageSection
          result={result}
          used={used}
          totalLayers={totalLayers}
          available={available}
          availableCount={availableCount}
          layerErrors={layerErrors}
        />

        <LayerDetails
          result={result}
          available={available}
          whitelisted={whitelisted}
        />

        <section
          className="report-section report-limitations"
          aria-labelledby="report-limitations-heading"
        >
          <h2 id="report-limitations-heading">Limitations</h2>
          <ul>
            <li>
              This report is a screening result, not proof that a site is safe
              or malicious.
            </li>
            <li>
              The displayed percentage is relative to the model's training data
              mix. It is not the real-world probability that a site is phishing.
            </li>
            <li>False positives and false negatives occur.</li>
            <li>Results describe the page only at scan time.</li>
            <li>A URL-only score did not check the page.</li>
          </ul>
        </section>

        <footer className="report-footer">
          <span>Generated by Phishing Website Detector v{APP_VERSION}</span>
          <span>Generated locally in your browser.</span>
        </footer>
      </article>
    </main>
  );
}

function CoverageSection({
  result,
  used,
  totalLayers,
  available,
  availableCount,
  layerErrors,
}) {
  const usedText = Number.isFinite(used)
    ? `${used} of ${totalLayers}`
    : "not available";
  const availableText =
    availableCount == null
      ? "not available"
      : `${availableCount} of ${totalLayers}`;

  return (
    <section className="report-section" aria-labelledby="report-coverage-heading">
      <h2 id="report-coverage-heading">Analysis coverage</h2>
      <dl className="report-facts">
        <Fact label="Layers used" value={usedText} />
        <Fact label="Layers available" value={availableText} />
        <Fact
          label="DNS resolved"
          value={formatBoolean(result?.dns_resolved)}
        />
        <Fact
          label="Partial analysis"
          value={formatBoolean(result?.partial_analysis)}
        />
        <Fact
          label="Scan timestamp (API)"
          value={formatTimestamp(result?.analyzed_at)}
        />
        <Fact
          label="Analysis latency"
          value={
            result?.latency_ms != null
              ? `${result.latency_ms} ms`
              : "not available"
          }
        />
      </dl>

      <div className="report-table-wrap">
        <table className="report-table">
          <caption className="report-visually-hidden">Layer coverage</caption>
          <thead>
            <tr>
              <th scope="col">Layer</th>
              <th scope="col">Status</th>
              <th scope="col">Score</th>
            </tr>
          </thead>
          <tbody>
            {LAYERS.map((layer) => {
              const isAvailable = available?.[layer.key];
              const score = result?.scores?.[`${layer.key}_score`];
              return (
                <tr key={layer.key}>
                  <th scope="row">{layer.label}</th>
                  <td>{layerStatus(isAvailable)}</td>
                  <td>
                    {isAvailable === false
                      ? "not available"
                      : formatScore(score)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {result?.analysis_note && (
        <p className="report-note">{String(result.analysis_note)}</p>
      )}

      <h3 className="report-subheading">Layer errors</h3>
      {layerErrors == null ? (
        <p className="report-muted">not available</p>
      ) : layerErrors.length === 0 ? (
        <p className="report-muted">None reported.</p>
      ) : (
        <ul className="report-error-list">
          {layerErrors.map(([layer, message]) => (
            <li key={layer}>
              <span className="report-mono">{String(layer)}</span>:{" "}
              {formatValue(message)}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Fact({ label, value }) {
  return (
    <div className="report-fact">
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

function LayerDetails({ result, available, whitelisted }) {
  return (
    <section className="report-section" aria-labelledby="report-layers-heading">
      <h2 id="report-layers-heading">Layer details</h2>

      <LayerBlock
        title="URL analysis"
        score={result?.scores?.url_score}
        available={available?.url}
        error={result?.layer_errors?.url}
      >
        {whitelisted && (
          <p className="report-note">
            Whitelisted domain - URL score clamped.
          </p>
        )}
        <UrlSignals
          signals={result?.url_signals}
          available={available?.url}
        />
      </LayerBlock>

      <LayerBlock
        title="Behavior analysis"
        score={result?.scores?.behavior_score}
        available={available?.behavior}
        error={result?.layer_errors?.behavior}
      >
        <BehaviorSignals
          signals={result?.behavioral_signals}
          available={available?.behavior}
        />
      </LayerBlock>

      <LayerBlock
        title="Visual match"
        score={result?.scores?.visual_score}
        available={available?.visual}
        error={result?.layer_errors?.visual}
      >
        <VisualDetails
          visual={result?.visual_match}
          available={available?.visual}
        />
      </LayerBlock>
    </section>
  );
}

function LayerBlock({ title, score, available, error, children }) {
  const scoreText = available === false ? "not available" : formatScore(score);

  return (
    <section className="report-layer" aria-label={`${title} details`}>
      <div className="report-layer-head">
        <h3>{title}</h3>
        <span className="report-layer-score">{scoreText}</span>
      </div>
      <p className="report-layer-status">
        {available === false
          ? "Layer did not run."
          : available === true
          ? "Layer ran."
          : "Layer status not available."}
      </p>
      {error != null && (
        <p className="report-error">
          <strong>Error:</strong> {formatValue(error)}
        </p>
      )}
      {available === false ? null : children}
    </section>
  );
}

function UrlSignals({ signals, available }) {
  if (available === false) return null;
  if (!Array.isArray(signals)) {
    return <p className="report-muted">not available</p>;
  }
  if (signals.length === 0) {
    return <p className="report-muted">No URL signals returned.</p>;
  }

  return (
    <ul className="report-signal-list">
      {signals.map((signal, index) => (
        <li key={`${signal?.feature ?? "signal"}-${index}`}>
          <span className="report-mono">{formatValue(signal?.feature)}</span>
          {signal?.value != null && signal.value !== "" && (
            <> = {formatValue(signal.value)}</>
          )}
          {signal?.importance != null && (
            <>
              {" "}
              <span className="report-muted-inline">
                (importance {formatNumber(signal.importance)})
              </span>
            </>
          )}
        </li>
      ))}
    </ul>
  );
}

function BehaviorSignals({ signals, available }) {
  if (available === false) return null;
  if (!Array.isArray(signals)) {
    return <p className="report-muted">not available</p>;
  }

  const fired = signals.filter((signal) => signal?.triggered === true);
  if (fired.length === 0) {
    return <p className="report-muted">No behavioral signals fired.</p>;
  }

  return (
    <ul className="report-signal-list">
      {fired.map((signal, index) => (
        <li key={`${signal?.signal ?? "signal"}-${index}`}>
          <strong>{formatValue(signal?.label || signal?.signal)}</strong>
          {signal?.severity && (
            <span className="report-severity">
              {" "}
              ({formatValue(signal.severity)})
            </span>
          )}
          {signal?.weight != null && (
            <span className="report-muted-inline">
              {" "}
              - weight {formatNumber(signal.weight, 2)}
            </span>
          )}
          {signal?.detail && (
            <div className="report-signal-detail">
              {formatValue(signal.detail)}
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}

function VisualDetails({ visual, available }) {
  if (available === false) return null;
  if (!visual || typeof visual !== "object") {
    return <p className="report-muted">not available</p>;
  }

  if (visual.status && visual.status !== "ok") {
    return <p className="report-muted">Status: {formatValue(visual.status)}</p>;
  }

  const metrics = [
    [
      "Matched brand",
      visual.matched_brand ? formatValue(visual.matched_brand) : "no match",
    ],
    ["ORB ratio", formatScore(visual.orb_ratio)],
    ["SSIM", formatScore(visual.ssim)],
    [
      "Reference screenshots",
      visual.reference_count != null
        ? formatValue(visual.reference_count)
        : null,
    ],
    [
      "Target keypoints",
      visual.target_keypoints != null
        ? formatValue(visual.target_keypoints)
        : null,
    ],
  ].filter(([, value]) => value != null);

  const matches = Array.isArray(visual.matches) ? visual.matches : [];

  return (
    <>
      <dl className="report-metrics">
        {metrics.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>

      {matches.length > 0 && (
        <div className="report-matches">
          <h4>Closest reference matches</h4>
          <ul className="report-signal-list">
            {matches.map((match, index) => (
              <li key={`${match?.brand ?? "match"}-${index}`}>
                <span className="report-mono">
                  {formatValue(match?.brand)}
                </span>
                {match?.combined != null && (
                  <> - {formatScore(match.combined)}</>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </>
  );
}
