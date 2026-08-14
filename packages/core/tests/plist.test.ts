import { describe, expect, it } from 'vitest';
import { parsePlist, plistGet } from '../src/plist.js';

const INFO_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.example.app</string>
	<key>NSCameraUsageDescription</key>
	<string></string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>
	<key>UIBackgroundModes</key>
	<array>
		<string>audio</string>
		<string>fetch</string>
	</array>
	<key>MaxCount</key>
	<integer>42</integer>
</dict>
</plist>
`;

describe('parsePlist', () => {
  it('reads top-level string values', () => {
    const result = parsePlist(INFO_PLIST);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.CFBundleIdentifier).toBe('com.example.app');
  });

  it('reads an empty string as an empty string, not as missing', () => {
    const result = parsePlist(INFO_PLIST);
    if (!result.ok) throw new Error('parse failed');
    expect(result.value.NSCameraUsageDescription).toBe('');
    expect('NSCameraUsageDescription' in result.value).toBe(true);
  });

  it('reads nested dictionaries and boolean values', () => {
    const result = parsePlist(INFO_PLIST);
    if (!result.ok) throw new Error('parse failed');
    expect(plistGet(result.value, 'NSAppTransportSecurity.NSAllowsArbitraryLoads')).toBe(true);
  });

  it('reads arrays and integers', () => {
    const result = parsePlist(INFO_PLIST);
    if (!result.ok) throw new Error('parse failed');
    expect(result.value.UIBackgroundModes).toEqual(['audio', 'fetch']);
    expect(result.value.MaxCount).toBe(42);
  });

  it('records the line of every key so findings can point at one', () => {
    const result = parsePlist(INFO_PLIST);
    if (!result.ok) throw new Error('parse failed');
    expect(result.keyLines.get('NSAppTransportSecurity.NSAllowsArbitraryLoads')).toBe(11);
    expect(result.keyLines.get('CFBundleIdentifier')).toBe(5);
  });

  it('decodes XML entities in string values', () => {
    const result = parsePlist(
      '<plist><dict><key>A</key><string>a &amp; b &lt;c&gt;</string></dict></plist>');
    if (!result.ok) throw new Error('parse failed');
    expect(result.value.A).toBe('a & b <c>');
  });

  // ── başarısızlık, sessiz boşluk değil ──
  it('fails loudly on a binary plist rather than returning an empty result', () => {
    const result = parsePlist('bplist00');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('(binary) plist');
  });

  it('fails on a file that is not a plist at all', () => {
    const result = parsePlist('{"json": true}');
    expect(result.ok).toBe(false);
  });

  it('fails on a truncated plist instead of returning half a dictionary', () => {
    const result = parsePlist('<plist><dict><key>A</key><string>a');
    expect(result.ok).toBe(false);
  });
});
