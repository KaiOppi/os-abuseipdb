<?php

/*
 * Copyright (C) 2026 Kai Schlestein
 * All rights reserved. BSD 2-Clause.
 */

namespace OPNsense\Abuseipdb\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = 'OPNsense\\Abuseipdb\\Abuseipdb';
    protected static $internalServiceTemplate = 'OPNsense/Abuseipdb';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceName = 'abuseipdb';

    /**
     * Accept a single IPv4/IPv6 address OR a CIDR range (e.g.
     * "203.0.113.0/24", "2a06:4880:8000::/64"). v0.14.0 (#11): the
     * self-defense / perma-block lists hold aggregated prefixes now, and
     * the whitelist accepts ranges (#9), so the plain FILTER_VALIDATE_IP
     * guard — which rejects any '/' — silently blocked every delete/add of
     * an aggregated entry (the confirm dialog showed, nothing happened).
     */
    private function validIpOrCidr(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
            return true;
        }
        if (strpos($ip, '/') === false) {
            return false;
        }
        [$addr, $len] = explode('/', $ip, 2);
        if ($len === '' || !ctype_digit($len)) {
            return false;
        }
        $len = (int)$len;
        if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return $len >= 0 && $len <= 32;
        }
        if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return $len >= 0 && $len <= 128;
        }
        return false;
    }

    /**
     * Trigger an ad-hoc blacklist download.
     */
    public function downloadAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $output = trim($backend->configdRun('abuseipdb download'));
            return ['status' => 'ok', 'output' => $output];
        }
        return ['status' => 'failed', 'message' => 'POST required'];
    }

    /**
     * Test connection to AbuseIPDB using stored API key.
     */
    public function testConnectionAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $output = trim($backend->configdRun('abuseipdb testconnection'));
            return ['status' => 'ok', 'output' => $output];
        }
        return ['status' => 'failed', 'message' => 'POST required'];
    }

    /**
     * Return aggregated statistics (blocked / reported / quota).
     */
    public function statsAction()
    {
        $backend = new Backend();
        $output = trim($backend->configdRun('abuseipdb stats'));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return ['status' => 'ok', 'data' => $data];
    }

    /**
     * Trigger firewall alias + block rule setup. Called after settings save.
     */
    public function setupAction()
    {
        if ($this->request->isPost()) {
            $backend = new Backend();
            $output = trim($backend->configdRun('abuseipdb setup'));
            return ['status' => 'ok', 'output' => $output];
        }
        return ['status' => 'failed', 'message' => 'POST required'];
    }

    /**
     * v0.16.0: OPNsense 26.7 moved the legacy firewall rule pages
     * (Firewall: Rules: <interface>) into the optional os-firewall-legacy
     * plugin. Rules stored in the legacy <filter> section keep working in
     * pf, but without that plugin nobody can see them in the GUI — and the
     * core migration assistant would copy them into the new Rules model,
     * leaving the plugin to re-create the legacy copies on its next save.
     * The legacy pages exist exactly when firewall_rules.php is installed.
     */
    private function legacyRulesUiAvailable(): bool
    {
        return file_exists('/usr/local/www/firewall_rules.php');
    }

    /**
     * Rule-style status for the GUI warning: should the operator be
     * nudged from "classic" to "automation"?
     */
    public function ruleStyleStatusAction()
    {
        $mdl = new \OPNsense\Abuseipdb\Abuseipdb();
        $style = (string)$mdl->rules->style;
        $last = (string)$mdl->rules->last_applied_style;
        $manage = (string)$mdl->rules->manage === '1';
        $legacy = $this->legacyRulesUiAvailable();
        // Warn when block rules currently sit in the hidden legacy section,
        // or would be placed there on the next save.
        $warn = !$legacy && ($last === 'classic' || ($style === 'classic' && $manage));
        return [
            'status' => 'ok',
            'legacy_ui' => $legacy,
            'style' => $style,
            'last_applied_style' => $last,
            'manage' => $manage,
            'warn' => $warn,
        ];
    }

    /**
     * One-click move of the block rules from the legacy <filter> section to
     * the new Rules model (rules.style = automation). setup.php does the
     * actual work: because last_applied_style is still "classic" it removes
     * the legacy rules before creating the new ones, in the fixed order
     * Perma-Block, Self-Defense, blacklist (#13). Never runs implicitly —
     * only when the operator presses the button.
     */
    public function migrateRuleStyleAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $cfg = \OPNsense\Core\Config::getInstance();
        $cfg->lock();
        try {
            $mdl = new \OPNsense\Abuseipdb\Abuseipdb();
            $mdl->rules->style = 'automation';
            $mdl->rules->manage = '1';
            $msgs = [];
            foreach ($mdl->performValidation() as $msg) {
                $msgs[] = $msg->getField() . ': ' . $msg->getMessage();
            }
            if (count($msgs) > 0) {
                return ['status' => 'failed', 'message' => implode('; ', $msgs)];
            }
            $mdl->serializeToConfig();
            $cfg->save();
        } finally {
            $cfg->unlock();
        }
        $backend = new Backend();
        $output = trim($backend->configdRun('abuseipdb setup'));
        return ['status' => 'ok', 'output' => $output];
    }

    /**
     * Return recent reports as JSON (for the Log tab in the plugin GUI).
     */
    public function reportsAction()
    {
        $limit = (int)($this->request->get('limit', 'int', 100));
        if ($limit < 1) $limit = 100;
        if ($limit > 500) $limit = 500;

        $backend = new Backend();
        $output = trim($backend->configdpRun('abuseipdb reports', [(string)$limit]));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return ['status' => 'ok', 'data' => $data];
    }

    /**
     * Return the live self-defense block list as JSON.
     */
    public function selfcareListAction()
    {
        $limit = (int)($this->request->get('limit', 'int', 200));
        if ($limit < 1) $limit = 200;
        if ($limit > 1000) $limit = 1000;

        $backend = new Backend();
        $output = trim($backend->configdpRun('abuseipdb selfcare_list', [(string)$limit]));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }

    /**
     * Return the Perma-Block list as JSON.
     */
    public function permabanListAction()
    {
        $limit = (int)($this->request->get('limit', 'int', 500));
        if ($limit < 1) $limit = 500;
        if ($limit > 5000) $limit = 5000;

        $backend = new Backend();
        $output = trim($backend->configdpRun('abuseipdb permaban_list', [(string)$limit]));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }

    /**
     * Add an IP to the Perma-Block list. POST with body {ip,note}.
     * No AbuseIPDB report is submitted — that decision is left to the operator.
     */
    public function permabanAddAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $ip = trim((string)$this->request->getPost('ip', 'striptags', ''));
        $note = trim((string)$this->request->getPost('note', 'striptags', ''));
        if ($ip === '' || !$this->validIpOrCidr($ip)) {
            return ['status' => 'failed', 'message' => 'invalid ip address'];
        }
        // Sanitise note: keep length bounded, strip control chars / commas
        // (they break configd's space-separated argv).
        $note = preg_replace('/[^A-Za-z0-9 _\-\.\:]/', '', $note);
        $note = substr($note ?: '', 0, 200);
        $args = [$ip, 'manual', $note !== '' ? $note : '-'];
        $backend = new Backend();
        $output = trim($backend->configdpRun('abuseipdb permaban_add', $args));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }

    /**
     * Remove an IP from the Perma-Block list. POST with body {ip}.
     */
    public function permabanRemoveAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $ip = trim((string)$this->request->getPost('ip', 'striptags', ''));
        if ($ip === '' || !$this->validIpOrCidr($ip)) {
            return ['status' => 'failed', 'message' => 'invalid ip address'];
        }
        $backend = new Backend();
        $output = trim($backend->configdpRun('abuseipdb permaban_remove', [$ip]));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }

    /**
     * Trigger an ad-hoc auto-promote scan.
     */
    public function permabanPromoteAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $backend = new Backend();
        $output = trim($backend->configdRun('abuseipdb permaban_scan'));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }

    /**
     * v0.9.0: remove a single IP from the self-defense list. POST {ip}.
     */
    public function selfcareRemoveAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $ip = trim((string)$this->request->getPost('ip', 'striptags', ''));
        if ($ip === '' || !$this->validIpOrCidr($ip)) {
            return ['status' => 'failed', 'message' => 'invalid ip address'];
        }
        $backend = new Backend();
        // 2nd arg is a placeholder; selfcare_remove only reads it when arg1
        // is the literal "all". Pass a no-op value to keep configd's argv
        // shape consistent.
        $output = trim($backend->configdpRun('abuseipdb selfcare_remove', [$ip, '-']));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }

    /**
     * v0.9.0: clear the entire active self-defense list. POST {confirm:"yes"}.
     */
    public function selfcareClearAllAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $confirm = trim((string)$this->request->getPost('confirm', 'striptags', ''));
        if (strtolower($confirm) !== 'yes') {
            return ['status' => 'failed',
                    'message' => 'confirmation required (POST confirm=yes)'];
        }
        $backend = new Backend();
        $output = trim($backend->configdpRun('abuseipdb selfcare_remove', ['all', 'yes']));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }

    /**
     * v0.9.0: return the operator-managed whitelist as JSON.
     */
    public function whitelistListAction()
    {
        $limit = (int)($this->request->get('limit', 'int', 500));
        if ($limit < 1) $limit = 500;
        if ($limit > 5000) $limit = 5000;

        $backend = new Backend();
        $output = trim($backend->configdpRun('abuseipdb whitelist_list', [(string)$limit]));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }

    /**
     * v0.9.0: add an IP to the whitelist. POST {ip, source?, note?}.
     */
    public function whitelistAddAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $ip = trim((string)$this->request->getPost('ip', 'striptags', ''));
        $source = trim((string)$this->request->getPost('source', 'striptags', 'manual'));
        $note = trim((string)$this->request->getPost('note', 'striptags', ''));
        if ($ip === '' || !$this->validIpOrCidr($ip)) {
            return ['status' => 'failed', 'message' => 'invalid ip address'];
        }
        $source = preg_replace('/[^A-Za-z0-9 _\-\.\:]/', '', $source) ?: 'manual';
        $note = preg_replace('/[^A-Za-z0-9 _\-\.\:]/', '', $note);
        $note = substr($note ?: '', 0, 200);
        $args = [$ip, $source !== '' ? $source : 'manual',
                 $note !== '' ? $note : '-'];
        $backend = new Backend();
        $output = trim($backend->configdpRun('abuseipdb whitelist_add', $args));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }

    /**
     * v0.9.0: remove an IP from the whitelist. POST {ip}.
     */
    public function whitelistRemoveAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $ip = trim((string)$this->request->getPost('ip', 'striptags', ''));
        if ($ip === '' || !$this->validIpOrCidr($ip)) {
            return ['status' => 'failed', 'message' => 'invalid ip address'];
        }
        $backend = new Backend();
        $output = trim($backend->configdpRun('abuseipdb whitelist_remove', [$ip]));
        $data = json_decode($output, true);
        if (!is_array($data)) {
            return ['status' => 'failed', 'raw' => $output];
        }
        return $data;
    }
}
