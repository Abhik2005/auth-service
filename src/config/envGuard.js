'use strict';

/**
 * Optimal string alignment distance (Levenshtein plus adjacent transposition).
 * Capped: returns a value greater than `limit` as soon as it is certain the
 * distance exceeds `limit`, so scanning many candidate names stays cheap.
 *
 * Adjacent transposition counts as a single edit because swapped letters
 * (`JWT_SECERT` for `JWT_SECRET`) are one of the most common typos and would
 * otherwise cost two edits and be missed.
 */
function editDistance(a, b, limit) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > limit) return limit + 1;

  let prevPrev = null;
  let prev = Array.from({ length: b.length + 1 }, (_unused, i) => i);

  for (let i = 1; i <= a.length; i += 1) {
    const current = [i];
    let rowMin = i;

    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let value = Math.min(prev[j] + 1, current[j - 1] + 1, prev[j - 1] + cost);

      if (prevPrev && i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        value = Math.min(value, prevPrev[j - 2] + 1);
      }

      current[j] = value;
      if (value < rowMin) rowMin = value;
    }

    if (rowMin > limit) return limit + 1;
    prevPrev = prev;
    prev = current;
  }

  return prev[b.length];
}

// A real setting with a redundant unit suffix, e.g. JWT_ACCESS_TTL_MS for
// JWT_ACCESS_TTL. Writing the value in the wrong unit is a silent footgun, so
// it is treated as a typo rather than ignored.
const UNIT_SUFFIX = /_(MS|MILLIS|MILLISECONDS|SEC|SECS|SECONDS|MIN|MINS|MINUTES|HRS|HOURS|DAYS|S|M|H|D)$/i;

/**
 * Returns environment variable names that look like a typo of a setting this
 * service defines.
 *
 * A prefix check is deliberately avoided: orchestrators inject variables such
 * as REDIS_PORT, REDIS_SERVICE_HOST, or MONGODB_PORT that legitimately share a
 * prefix with ours, and aborting boot on those turns a typo guard into a
 * deployment outage. A name is only reported when it is a small edit away from
 * a real setting, or when it is a real setting carrying a redundant unit
 * suffix.
 */
function misspeltVariables(environment, knownKeys) {
  const known = new Set(knownKeys);
  const expectedNames = [...known];

  return Object.keys(environment).filter((name) => {
    if (known.has(name)) return false;

    const withoutUnit = name.replace(UNIT_SUFFIX, '');
    if (withoutUnit !== name && known.has(withoutUnit)) return true;

    return expectedNames.some((expected) => {
      const limit = expected.length > 12 ? 2 : 1;
      return editDistance(name, expected, limit) <= limit;
    });
  });
}

module.exports = { editDistance, misspeltVariables };
