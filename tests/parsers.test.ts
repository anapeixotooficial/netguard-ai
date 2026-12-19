import { describe, expect, it } from 'vitest';
import { parseLogBatch, parseLogLine } from '../src/parsers/logs.js';

describe('parsers/logs', () => {
  it('parses a Snort/Suricata fast alert line with classification, priority, ports and bytes', () => {
    const line =
      '03/19-14:22:01.123456  [**] [1:2001219:20] ET SCAN Potential SSH Scan [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 198.51.100.42:54321 -> 10.20.1.15:22 BYTES=1024';

    const evt = parseLogLine(line);
    expect(evt).not.toBeNull();
    expect(evt?.source).toBe('suricata');
    expect(evt?.signature).toBe('ET SCAN Potential SSH Scan');
    expect(evt?.classification).toBe('Attempted Information Leak');
    expect(evt?.priority).toBe(2);
    expect(evt?.protocol).toBe('TCP');
    expect(evt?.srcIp).toBe('198.51.100.42');
    expect(evt?.srcPort).toBe(54321);
    expect(evt?.dstIp).toBe('10.20.1.15');
    expect(evt?.dstPort).toBe(22);
    expect(evt?.bytes).toBe(1024);
  });

  it('parses a Suricata EVE JSON alert line', () => {
    const line = JSON.stringify({
      timestamp: '2026-03-19T14:22:01.000Z',
      event_type: 'alert',
      src_ip: '198.51.100.99',
      src_port: 51200,
      dest_ip: '10.20.1.15',
      dest_port: 443,
      proto: 'TCP',
      alert: {
        action: 'allowed',
        signature: 'ET EXFIL Suspicious Outbound Transfer',
        category: 'Potential Corporate Privacy Violation',
        severity: 1,
      },
      flow: { bytes_toserver: 2500000, bytes_toclient: 50000 },
    });

    const evt = parseLogLine(line);
    expect(evt).not.toBeNull();
    expect(evt?.source).toBe('suricata');
    expect(evt?.srcIp).toBe('198.51.100.99');
    expect(evt?.dstPort).toBe(443);
    expect(evt?.bytes).toBe(2550000);
  });

  it('parses an iptables kernel firewall DROP log line', () => {
    const line =
      'Mar 19 14:22:05 fw-edge-01 kernel: [12345.678] [IPTABLES-DROP] IN=eth0 OUT= SRC=198.51.100.42 DST=10.20.1.15 LEN=60 PROTO=TCP SPT=51234 DPT=3306 SYN';

    const evt = parseLogLine(line);
    expect(evt).not.toBeNull();
    expect(evt?.source).toBe('iptables');
    expect(evt?.action).toBe('DROP');
    expect(evt?.protocol).toBe('TCP');
    expect(evt?.srcIp).toBe('198.51.100.42');
    expect(evt?.srcPort).toBe(51234);
    expect(evt?.dstIp).toBe('10.20.1.15');
    expect(evt?.dstPort).toBe(3306);
    expect(evt?.bytes).toBe(60);
  });

  it('returns null for unrecognized lines and tracks failed lines in batch mode', () => {
    expect(parseLogLine('just some random text without log fields')).toBeNull();

    const batch = parseLogBatch([
      '# comment line ignored',
      '03/19-14:22:01.000000  [**] [1:100:1] Test Alert [**] {UDP} 198.51.100.10:5353 -> 10.0.0.1:53',
      'invalid log line',
    ]);
    expect(batch.events).toHaveLength(1);
    expect(batch.failedLines).toHaveLength(1);
    expect(batch.failedLines[0]?.lineNumber).toBe(3);
  });
});
