'use strict';

const fs = require('fs');
const path = require('path');

function collectExpressRoutes(app) {
  const routes = new Set();

  function normalizePath(p) {
    return p.replace(/:([A-Za-z0-9_]+)/g, '{$1}');
  }

  for (const layer of app._router.stack) {
    if (layer.route) {
      const routePath = normalizePath(layer.route.path);
      for (const method of Object.keys(layer.route.methods)) {
        if (layer.route.methods[method]) {
          routes.add(`${method.toUpperCase()} ${routePath}`);
        }
      }
    } else if (layer.name === 'router' && layer.handle?.stack) {
      for (const sub of layer.handle.stack) {
        if (sub.route) {
          const full = normalizePath(`/api/auth${sub.route.path}`);
          for (const method of Object.keys(sub.route.methods)) {
            if (sub.route.methods[method]) {
              routes.add(`${method.toUpperCase()} ${full}`);
            }
          }
        }
      }
    }
  }

  return routes;
}

function parseOpenApiPathsAndComponents(yamlText) {
  const lines = yamlText.split(/\r?\n/);
  const routes = new Set();
  const components = new Set();
  const refs = [];

  let section = '';
  let componentGroup = '';
  let currentPath = '';

  for (const line of lines) {
    const refMatch = /\$ref:\s*['"]?#\/components\/([^/]+)\/([^'"\s]+)['"]?/.exec(line);
    if (refMatch) refs.push(`${refMatch[1]}.${refMatch[2]}`);

    if (/^components:\s*$/.test(line)) {
      section = 'components';
      continue;
    }
    if (/^paths:\s*$/.test(line)) {
      section = 'paths';
      continue;
    }
    if (/^[a-zA-Z0-9_-]+:\s*/.test(line) && !line.startsWith(' ')) {
      section = '';
      continue;
    }

    if (section === 'components') {
      const grp = /^ {2}([a-zA-Z0-9_-]+):\s*$/.exec(line);
      if (grp) {
        componentGroup = grp[1];
        continue;
      }
      const item = /^ {4}([a-zA-Z0-9_-]+):\s*$/.exec(line);
      if (item && componentGroup) {
        components.add(`${componentGroup}.${item[1]}`);
      }
    }

    if (section === 'paths') {
      const pMatch = /^ {2}(\/[^:]+):\s*$/.exec(line);
      if (pMatch) {
        currentPath = pMatch[1];
        continue;
      }
      const mMatch = /^ {4}(get|post|put|patch|delete|head|options):\s*$/.exec(line);
      if (mMatch && currentPath) {
        routes.add(`${mMatch[1].toUpperCase()} ${currentPath}`);
      }
    }
  }

  return { routes, components, refs };
}

describe('openapi.yaml specification parity', () => {
  const specPath = path.resolve(__dirname, '../openapi.yaml');
  const yamlText = fs.readFileSync(specPath, 'utf8');

  it('declares OpenAPI 3.1.0 and valid internal $refs', () => {
    expect(yamlText).toMatch(/^openapi:\s*3\.1\.0\b/m);
    const { components, refs } = parseOpenApiPathsAndComponents(yamlText);
    expect(refs.length).toBeGreaterThan(0);
    for (const ref of refs) {
      expect(components.has(ref)).toBe(true);
    }
  });

  it('matches every Express route bidirectionally', () => {
    const app = require('../src/app');
    const expressRoutes = collectExpressRoutes(app);
    const { routes: specRoutes } = parseOpenApiPathsAndComponents(yamlText);

    const missingInSpec = [...expressRoutes].filter((r) => !specRoutes.has(r));
    const extraInSpec = [...specRoutes].filter((r) => !expressRoutes.has(r));

    expect(missingInSpec).toEqual([]);
    expect(extraInSpec).toEqual([]);
    expect(specRoutes.size).toBe(39);
  });
});
