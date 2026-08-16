import { describe, expect, it } from 'vitest';
import { parsePlist, plistGet } from '../src/core/plist.js';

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

  // ── failure, not a silent blank ──
  it('fails loudly on a binary plist rather than returning an empty result', () => {
    const result = parsePlist('bplist00');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('Binary plist is not supported');
  });

  it('fails on a file that is not a plist at all', () => {
    const result = parsePlist('{"json": true}');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('not an XML plist');
  });

  it('fails on a truncated plist instead of returning half a dictionary', () => {
    const result = parsePlist('<plist><dict><key>A</key><string>a');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('not closed');
  });

  it('resolves a key that itself contains dots', () => {
    const result = parsePlist(`<plist><dict>
	<key>NSAppTransportSecurity</key>
	<dict><key>NSExceptionDomains</key><dict>
		<key>api.example.com</key>
		<dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>
	</dict></dict>
</dict></plist>`);
    if (!result.ok) throw new Error('parse failed');
    expect(plistGet(result.value,
      'NSAppTransportSecurity.NSExceptionDomains.api.example.com.NSExceptionAllowsInsecureHTTPLoads')).toBe(true);
    expect(plistGet(result.value,
      ['NSAppTransportSecurity', 'NSExceptionDomains', 'api.example.com', 'NSExceptionAllowsInsecureHTTPLoads'])).toBe(true);
  });

  it('returns undefined for a path that does not exist, not a partial match', () => {
    const result = parsePlist('<plist><dict><key>a.b</key><string>x</string></dict></plist>');
    if (!result.ok) throw new Error('parse failed');
    expect(plistGet(result.value, 'a.b')).toBe('x');
    expect(plistGet(result.value, 'a')).toBeUndefined();
    expect(plistGet(result.value, 'a.b.c')).toBeUndefined();
  });

  it('keeps keyLines distinct for the same key name in sibling array dicts', () => {
    const result = parsePlist(`<plist><dict>
	<key>Items</key>
	<array>
		<dict><key>Name</key><string>first</string></dict>
		<dict><key>Name</key><string>second</string></dict>
	</array>
</dict></plist>`);
    if (!result.ok) throw new Error('parse failed');
    expect(result.keyLines.get('Items.0.Name')).toBe(4);
    expect(result.keyLines.get('Items.1.Name')).toBe(5);
  });

  it('does not silently coerce a non-decimal integer body', () => {
    const result = parsePlist(
      '<plist><dict><key>A</key><integer>0x1A</integer></dict></plist>');
    if (!result.ok) throw new Error('parse failed');
    expect(result.value.A).toBe('0x1A');
  });
});
