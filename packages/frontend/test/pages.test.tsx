import { expect, test } from 'bun:test';
import { renderToString } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom/server';
import App from '../src/App';

const render = (location: string) =>
  renderToString(
    <StaticRouter location={location}>
      <App />
    </StaticRouter>
  );

// A responder must not mistake a page without data for a case without findings
test.each(['/', '/cases', '/cases/CASE-1-ABCD'])('%s says that it has no data', (location) => {
  const html = render(location);
  expect(html).toContain('not connected to any case data');
  expect(html).not.toMatch(/>\s*0\s*</);
  expect(html).not.toMatch(/No findings|No cases|Loading|will appear/);
});

test('the dashboard shows every number as not available', () => {
  const html = render('/');
  for (const title of ['Active Cases', 'Critical Findings', 'Running Workflows']) {
    expect(html).toMatch(new RegExp(`${title}</h3><p[^>]*>Not available</p>`));
  }
});
