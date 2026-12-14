'use strict';
// VaultGuard settings tab (PluginSettingTab). Uses Setting.setHeading() and sentence case.

const { PluginSettingTab, Setting, Notice } = require('obsidian');
const { parseSchemaRulesetsJson } = require('../engine/schema');
const { POLAR_CHECKOUT_URL, POLAR_VALIDATE_URL } = require('../license/polar');

class VaultGuardSettingTab extends PluginSettingTab {
  constructor(obsidianApp, plugin) {
    super(obsidianApp, plugin);
    this.plugin = plugin;
  }

  display() {
    const { containerEl } = this;
    containerEl.empty();

    new Setting(containerEl).setName('Scanning').setHeading();
    new Setting(containerEl)
      .setName('Strict case matching')
      .setDesc('Report links whose letter casing differs from the target file path as info findings.')
      .addToggle((t) => {
        t.setValue(this.plugin.settings.strictCase);
        t.onChange(async (v) => { this.plugin.settings.strictCase = v; await this.plugin.saveSettings(); });
      });

    new Setting(containerEl)
      .setName('Ignore patterns')
      .setDesc('One glob per line (for example: templates/**).')
      .addTextArea((t) => {
        t.setPlaceholder('templates/**\narchive/**');
        t.setValue(this.plugin.settings.ignorePatterns.join('\n'));
        t.onChange(async (v) => {
          this.plugin.settings.ignorePatterns = v.split('\n').map((l) => l.trim()).filter(Boolean);
          await this.plugin.saveSettings();
        });
      });

    new Setting(containerEl)
      .setName('Export folder')
      .setDesc('Vault folder for exported Pro reports and rollback manifests (always excluded from vault scans).')
      .addText((t) => {
        t.setPlaceholder('VaultGuard-Reports');
        t.setValue(this.plugin.settings.exportFolder);
        t.onChange(async (v) => { this.plugin.settings.exportFolder = v.trim() || 'VaultGuard-Reports'; await this.plugin.saveSettings(); });
      });

    const formatSetting = new Setting(containerEl)
      .setName('Export format')
      .setDesc('Default format used by the export report command (Markdown, CSV, or JSON).');
    if (typeof formatSetting.addDropdown === 'function') {
      formatSetting.addDropdown((d) => {
        d.addOption('markdown', 'Markdown (.md)');
        d.addOption('csv', 'CSV (.csv)');
        d.addOption('json', 'JSON (.json)');
        d.setValue(this.plugin.settings.exportFormat || 'markdown');
        d.onChange(async (v) => { this.plugin.settings.exportFormat = v; await this.plugin.saveSettings(); });
      });
    } else {
      formatSetting
        .addButton((b) => b.setButtonText('Markdown').onClick(async () => { this.plugin.settings.exportFormat = 'markdown'; await this.plugin.saveSettings(); }))
        .addButton((b) => b.setButtonText('CSV').onClick(async () => { this.plugin.settings.exportFormat = 'csv'; await this.plugin.saveSettings(); }))
        .addButton((b) => b.setButtonText('JSON').onClick(async () => { this.plugin.settings.exportFormat = 'json'; await this.plugin.saveSettings(); }));
    }

    new Setting(containerEl).setName('Frontmatter schemas').setHeading();
    new Setting(containerEl)
      .setName('Schema rulesets JSON')
      .setDesc('Per-folder or per-tag required keys, types, enums, regex patterns, and defaults.')
      .addTextArea((t) => {
        t.setPlaceholder('[{"id":"blog","match":{"folder":"blog/"},"required":["title","date"]}]');
        t.setValue(this.plugin.settings.schemaRulesetsJson);
        t.onChange(async (v) => { this.plugin.settings.schemaRulesetsJson = v; await this.plugin.saveSettings(); });
      })
      .addButton((b) => {
        b.setButtonText('Validate JSON').onClick(() => {
          const c = parseSchemaRulesetsJson(this.plugin.settings.schemaRulesetsJson);
          new Notice(c.ok ? `Valid schema JSON (${c.rulesets.length} ruleset(s)).` : c.error);
        });
      });

    new Setting(containerEl).setName('Pro license').setHeading();
    const st = this.plugin.getLicenseState();
    new Setting(containerEl)
      .setName('Current tier')
      .setDesc(st.valid && st.tier === 'pro' ? `Active Pro (${st.status === 'offline_grace' ? '30-day offline grace' : 'verified'}).` : 'Free Core (100% offline). Optional $19 lifetime Pro unlocks schemas, bulk repairs, and exports.')
      .addButton((b) => {
        b.setButtonText('Get Pro license').onClick(() => {
          if (!POLAR_CHECKOUT_URL || POLAR_CHECKOUT_URL.includes('PLACEHOLDER')) {
            new Notice('Pro checkout link is not configured yet. See POLAR-SETUP.md.');
            return;
          }
          if (typeof window !== 'undefined' && typeof window.open === 'function') window.open(POLAR_CHECKOUT_URL, '_blank', 'noopener,noreferrer');
        });
      });

    new Setting(containerEl)
      .setName('Polar.sh license key')
      .setDesc('Optional lifetime Pro license key. Free Core never makes network calls.')
      .addText((t) => {
        t.setPlaceholder('VGPRO-XXXX-XXXX-XXXX');
        t.setValue(this.plugin.settings.licenseKey);
        t.onChange(async (v) => { this.plugin.settings.licenseKey = v.trim(); await this.plugin.saveSettings(); });
      });

    new Setting(containerEl)
      .setName('License actions')
      .setDesc('Sends only key and organization_id to Polar.sh.')
      .addButton((b) => b.setButtonText('Activate license').setCta().onClick(async () => {
        try { const r = await this.plugin.activateOrVerifyLicense(); new Notice(r.message); }
        catch (err) { new Notice(`License activation failed: ${err && err.message ? err.message : 'Unknown error'}`); }
        this.display();
      }))
      .addButton((b) => b.setButtonText('Re-verify license').onClick(async () => {
        try { const r = await this.plugin.activateOrVerifyLicense(); new Notice(r.message); }
        catch (err) { new Notice(`License verification failed: ${err && err.message ? err.message : 'Unknown error'}`); }
        this.display();
      }))
      .addButton((b) => b.setButtonText('Clear license').onClick(async () => {
        try { const r = await this.plugin.clearStoredLicense(); new Notice(r.message); }
        catch (err) { new Notice(`Could not clear license: ${err && err.message ? err.message : 'Unknown error'}`); }
        this.display();
      }));

    containerEl.createDiv({
      cls: 'vg-disclosure-note',
      text: `Network disclosure: Free Core is 100% offline. Activation posts only {"key","organization_id"} to ${POLAR_VALIDATE_URL}. Active Pro caches also attempt one background re-verification on plugin load within 5 days of the 30-day offline grace expiry. Zero vault data or telemetry sent.`,
    });
  }
}

module.exports = { VaultGuardSettingTab };
