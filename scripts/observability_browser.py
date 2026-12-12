#!/usr/bin/env python3
"""Browser regression: frontend → backend → function → SQL and linked exception."""
import os
import sys
import time
from playwright.sync_api import expect, sync_playwright
from portal_smoke import PortalHarness, navigate


def demo_trace():
    start = time.time_ns() - 1_000_000_000
    trace = 'a' * 32
    def attrs(values):
        return [{'key': key, 'value': {'stringValue': value}} for key, value in values.items()]
    spans = []
    for index, (name, kind, offset, duration, metadata) in enumerate([
        ('browser GET', 3, 0, 100, {'kiwidefender.layer': 'frontend'}),
        ('GET /orders', 2, 10, 80, {}),
        ('Orders#create', 1, 20, 60, {}),
        ('SELECT orders', 3, 50, 25, {'db.system': 'postgresql', 'db.operation.name': 'SELECT', 'db.namespace': 'demo-orders', 'db.response.returned_rows': '12000', 'db.statement': 'SELECT * FROM orders WHERE id = ?'}),
    ]):
        span = dict(traceId=trace, spanId=f'{index + 1:016x}', name=name, kind=kind,
                    startTimeUnixNano=str(start + offset * 1_000_000), endTimeUnixNano=str(start + (offset + duration) * 1_000_000),
                    attributes=attrs(metadata), status={'code': 2 if index == 3 else 1})
        if index:
            span['parentSpanId'] = f'{index:016x}'
        if index == 3:
            span['events'] = [dict(name='exception', timeUnixNano=span['endTimeUnixNano'], attributes=attrs({
                'exception.type': 'QueryError', 'exception.message': 'Synthetic query failure', 'exception.stacktrace': 'Orders#create at orders.rb:10'}))]
        spans.append(span)
    payload = {'resourceSpans': [{'resource': {'attributes': attrs({'service.name': 'demo-orders'})}, 'scopeSpans': [{'spans': spans}]}]}
    return payload


def main():
    h = PortalHarness(sys.argv[1] if len(sys.argv) > 1 else 'bin/kiwidefender-portal')
    try:
        payload = demo_trace()
        assert h.ingest(payload, '/v1/traces')[0] == 200
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH'), headless=True)
            page = browser.new_page(viewport={'width': 1440, 'height': 1000})
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.goto(h.origin)
            page.locator('#admin-token').fill(h.admin)
            page.get_by_role('button', name='Unlock console').click()
            navigate(page, 'observability')
            page.get_by_role('button', name='Analyze SQL', exact=True).click()
            expect(page.locator('#detail')).to_contain_text('Large result (≥10,000 rows)')
            expect(page.locator('#detail')).to_contain_text('Reported errors')
            expect(page.locator('#detail')).to_contain_text('12000')
            page.get_by_role('button', name='Open latest trace', exact=True).click()
            expect(page.get_by_role('heading', name='Trace waterfall', exact=True)).to_be_visible()
            expect(page.locator('.trace-row')).to_have_count(4)
            for layer in ['Frontend', 'Backend', 'Function', 'Database']:
                expect(page.locator('.trace-select strong').filter(has_text=layer)).to_be_visible()
            tracks = page.locator('.trace-timeline').evaluate_all('nodes => nodes.map(n => n.getBoundingClientRect().x)')
            assert max(tracks) - min(tracks) < 1, tracks
            expect(page.locator('.trace-bar-error')).to_have_count(1)
            bars = page.locator('.trace-bar').evaluate_all('nodes => nodes.map(n => n.getBoundingClientRect().width)')
            assert abs(bars[0] / bars[3] - 4) < .05, bars
            expect(page.locator('.trace-query')).to_contain_text('SELECT * FROM orders WHERE id = ?')
            page.locator('#detail').screenshot(path='/tmp/kiwidefender-trace-waterfall.png')
            page.get_by_role('button', name='Inspect SELECT orders', exact=True).click()
            expect(page.get_by_role('heading', name='Database query', exact=True)).to_be_visible()
            page.locator('#detail').get_by_role('button', name='Inspect exception', exact=True).click()
            expect(page.get_by_role('heading', name='Stack trace', exact=True)).to_be_visible()
            expect(page.locator('#detail')).to_contain_text('Orders#create at orders.rb:10')
            page.get_by_role('button', name='Back', exact=True).click()
            page.get_by_role('button', name='Back', exact=True).click()
            expect(page.get_by_role('heading', name='Trace waterfall', exact=True)).to_be_visible()
            page.get_by_role('button', name='Toggle GET /orders', exact=True).click()
            expect(page.locator('.trace-row')).to_have_count(2)
            page.set_viewport_size({'width': 390, 'height': 844})
            assert page.locator('#detail').evaluate('e => e.scrollWidth <= e.clientWidth + 1')
            assert not errors, errors
            browser.close()
        print('Trace waterfall, query, exception, navigation and mobile checks passed')
    finally:
        h.close()


if __name__ == '__main__':
    main()
