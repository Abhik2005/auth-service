'use strict';

const counters = new Map();
const histograms = new Map();
const gauges = new Map();

const MAX_SERIES = 2000;
const MAX_GAUGES = 200;
const DEFAULT_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];

function formatLabels(labels) {
  const entries = Object.entries(labels || {})
    .filter(([, v]) => v !== undefined && v !== null)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}="${String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`);
  return entries.join(',');
}

function key(name, labels) {
  const formatted = formatLabels(labels);
  return formatted ? `${name}{${formatted}}` : name;
}

function inc(name, labels, value = 1) {
  const k = key(name, labels);
  if (!counters.has(k) && counters.size >= MAX_SERIES) return;
  counters.set(k, (counters.get(k) || 0) + value);
}

function observe(name, labels, value) {
  const k = key(name, labels);
  let entry = histograms.get(k);
  if (!entry) {
    if (histograms.size >= MAX_SERIES) return;
    entry = { buckets: new Map(DEFAULT_BUCKETS.map((b) => [b, 0])), count: 0, sum: 0 };
    histograms.set(k, entry);
  }
  entry.count += 1;
  entry.sum += value;
  for (const b of DEFAULT_BUCKETS) {
    if (value <= b) entry.buckets.set(b, entry.buckets.get(b) + 1);
  }
}

function setGauge(name, labels, value) {
  const k = key(name, labels);
  if (!gauges.has(k) && gauges.size >= MAX_GAUGES) return;
  gauges.set(k, value);
}

function parseKey(k) {
  const brace = k.indexOf('{');
  if (brace === -1) return { name: k, labels: '' };
  return { name: k.slice(0, brace), labels: k.slice(brace + 1, k.lastIndexOf('}')) };
}

function render() {
  const lines = [];
  const typed = new Set();

  const ensureType = (name, type) => {
    if (typed.has(name)) return;
    typed.add(name);
    lines.push(`# TYPE ${name} ${type}`);
  };

  for (const [k, value] of counters) {
    ensureType(parseKey(k).name, 'counter');
    lines.push(`${k} ${value}`);
  }

  for (const [k, entry] of histograms) {
    const { name, labels } = parseKey(k);
    ensureType(name, 'histogram');
    const bucketLine = (extra) => `${name}{${[labels, extra].filter(Boolean).join(',')}}`;
    const suffixLine = (suffix) => (labels ? `${name}_${suffix}{${labels}}` : `${name}_${suffix}`);

    for (const [bucket, count] of entry.buckets) {
      lines.push(`${bucketLine(`le="${bucket}"`)} ${count}`);
    }
    lines.push(`${bucketLine('le="+Inf"')} ${entry.count}`);
    lines.push(`${suffixLine('sum')} ${entry.sum}`);
    lines.push(`${suffixLine('count')} ${entry.count}`);
  }

  for (const [k, value] of gauges) {
    ensureType(parseKey(k).name, 'gauge');
    lines.push(`${k} ${value}`);
  }

  return `${lines.join('\n')}\n`;
}

function reset() {
  counters.clear();
  histograms.clear();
  gauges.clear();
}

module.exports = { inc, observe, setGauge, render, reset };
