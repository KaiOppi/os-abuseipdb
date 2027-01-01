/*
 * Copyright (c) 2026 Kai Schlestein
 * BSD 2-Clause.
 */

export default class AbuseIPDB extends BaseWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 30;
    }

    getMarkup() {
        let $wrap = $('<div class="os-abuseipdb-widget" style="font-size:12px;"></div>');
        $wrap.html(`
            <table style="width:100%">
                <tr><td style="color:#555">${this.translations.blocklist}</td>
                    <td style="text-align:right"><b><span id="ab-count">—</span></b></td></tr>
                <tr><td style="color:#555">${this.translations.last_download}</td>
                    <td style="text-align:right"><span id="ab-last">—</span></td></tr>
                <tr><td style="color:#555">${this.translations.quota_report}</td>
                    <td style="text-align:right"><span id="ab-quota-report">—</span></td></tr>
                <tr><td style="color:#555">${this.translations.quota_check}</td>
                    <td style="text-align:right"><span id="ab-quota-check">—</span></td></tr>
                <tr><td style="color:#555">${this.translations.reports_today}</td>
                    <td style="text-align:right"><span id="ab-today">—</span></td></tr>
                <tr><td style="color:#555">${this.translations.reports_total}</td>
                    <td style="text-align:right"><span id="ab-total">—</span></td></tr>
                <tr><td style="color:#555">${this.translations.selfcare_active}</td>
                    <td style="text-align:right"><span id="ab-sc-active">—</span> / <span id="ab-sc-total">—</span></td></tr>
            </table>
            <div style="margin-top:6px;text-align:right">
                <a href="/ui/abuseipdb/" style="font-size:11px">${this.translations.settings} &rarr;</a>
            </div>
        `);
        return $wrap;
    }

    _fmtTs(ts) {
        if (!ts) return '—';
        let d = new Date(ts * 1000);
        return d.toLocaleString();
    }

    // v0.16.1: the widget used to show the *blacklist download* quota
    // (e.g. 83 of 100) under the label "API quota left".
    _fmtQuota(q) {
        if (!q || q.remaining === null || q.remaining === undefined) return '—';
        return q.remaining.toLocaleString() + (q.limit ? ' of ' + q.limit.toLocaleString() : '');
    }

    async onMarkupRendered() {
        return this.onWidgetTick();
    }

    async onWidgetTick() {
        try {
            const resp = await $.ajax({url: '/api/abuseipdb/service/stats', type: 'GET', dataType: 'json', timeout: 5000});
            if (!resp || resp.status !== 'ok') return;
            const d = resp.data;
            $('#ab-count', this.$widget).text((d.blocklist_ips || 0).toLocaleString());
            $('#ab-last', this.$widget).text(this._fmtTs(d.blocklist_last_update));
            $('#ab-quota-report', this.$widget).text(this._fmtQuota((d.quota || {}).report));
            $('#ab-quota-check', this.$widget).text(this._fmtQuota((d.quota || {}).check));
            $('#ab-today', this.$widget).text(d.reports_today || 0);
            $('#ab-total', this.$widget).text(d.reports_total || 0);
            $('#ab-sc-active', this.$widget).text((d.selfcare_active || 0).toLocaleString());
            $('#ab-sc-total', this.$widget).text((d.selfcare_total || 0).toLocaleString());
        } catch (e) {
            // silent — plugin may be disabled
        }
    }
}
