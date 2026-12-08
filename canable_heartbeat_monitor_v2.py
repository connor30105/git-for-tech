"""Passive project-specific Cyphal v1.0 Classic CAN heartbeat monitor.
Sources: python-can 4.6.1 SLCAN API; OpenCyphal public_regulated_data_types
uavcan/node/7509.Heartbeat.1.0.dsdl; Cyphal/CAN specification;
user's G491_3 EPS and G474_3 OBC firmware. No CAN send() calls.
Host arrival timestamps, not hardware timestamps. Not a full Cyphal stack.
"""
import argparse
import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from time import monotonic
from types import SimpleNamespace

NODES = {10: 'OBC', 20: 'EPS'}
SUBJECT = 7509
HEALTH = ('NOMINAL', 'ADVISORY', 'CAUTION', 'WARNING')
MODE = {0: 'OPERATIONAL', 1: 'INITIALIZATION', 2: 'MAINTENANCE', 3: 'SOFTWARE_UPDATE'}
FIELDS = ['time_local', 'elapsed_ms', 'event', 'node_id', 'node', 'can_id',
          'extended', 'fd', 'remote', 'error', 'dlc', 'raw_hex', 'backend_timestamp_s',
          'uptime_s', 'health', 'mode', 'vendor', 'transfer_id', 'gap_ms', 'age_ms',
          'state', 'rx_count', 'fault_count', 'note']


def decode(msg):
    """Return (node, fields, reason); node=None for non-target traffic.
    Cyphal v1.0 message ID, priority may vary. Strict Classic CAN only.
    """
    cid = msg.arbitration_id
    node = cid & 0x7F
    # Message identifier bits 25..0; ignore reserved bits 22 and 21 on RX.
    if not msg.is_extended_id or node not in NODES or (cid & 0x039FFF80) != (SUBJECT << 8):
        return None, None, ''
    d = bytes(msg.data)
    if msg.is_remote_frame or msg.is_error_frame or msg.is_fd:
        return node, None, 'not a Classic CAN data frame'
    if msg.dlc != 8 or len(d) != 8:
        return node, None, 'expected 8 bytes'
    if d[7] & 0xE0 != 0xE0:
        return node, None, 'invalid single-frame tail'
    if d[4] & 0xFC or d[5] & 0xF8:
        return node, None, 'nonzero reserved payload bits (strict project profile)'
    return node, dict(uptime_s=int.from_bytes(d[:4], 'little'), health=d[4] & 3,
                      mode=d[5] & 7, vendor=d[6], transfer_id=d[7] & 31), ''


@dataclass
class NodeState:
    state: str = 'WAITING'
    last: float | None = None
    tid: int | None = None
    uptime: int | None = None
    count: int = 0
    faults: int = 0

    def expire(self, now, timeout):
        if self.state == 'ONLINE' and now - self.last >= timeout:
            self.state = 'OFFLINE'
            self.faults += 1
            return True
        return False

    def accept(self, now, data):
        gap = None if self.last is None else (now - self.last) * 1000
        previous = self.state
        notes = []
        restart = self.uptime is not None and data['uptime_s'] < self.uptime
        if restart:
            notes.append('UPTIME_DECREASE (restart or timer wrap possible)')
        if self.tid is not None and not restart:
            delta = (data['transfer_id'] - self.tid) & 31
            if delta != 1:
                notes.append(f'TID_DISCONTINUITY delta={delta}; not proof of loss')
            if delta == 0 and previous == 'ONLINE' and data['uptime_s'] == self.uptime:
                return 'DUPLICATE', gap, '; '.join(notes)
        self.last = now
        self.tid = data['transfer_id']
        self.uptime = data['uptime_s']
        self.state = 'ONLINE'
        self.count += 1
        event = {'WAITING': 'FIRST_RX', 'NOT_SEEN': 'FIRST_RX', 'OFFLINE': 'RECOVERED'}.get(previous, 'HEARTBEAT')
        return event, gap, '; '.join(notes)


def test():
    def frame(cid=0x107D5514, tid=0, uptime=67, **kw):
        args = dict(arbitration_id=cid, is_extended_id=True, is_fd=False,
                    is_remote_frame=False, is_error_frame=False, dlc=8,
                    data=uptime.to_bytes(4, 'little') + bytes([0, 0, 0, 0xE0 | tid]))
        args.update(kw)
        return SimpleNamespace(**args)
    n, d, err = decode(frame(tid=31))
    assert n == 20 and d['uptime_s'] == 67 and d['transfer_id'] == 31 and not err
    assert decode(frame(cid=0x107D550A))[0] == 10
    assert decode(frame(cid=0x0C7D5514))[0] == 20  # different priority
    assert decode(frame(cid=0x101D5514))[0] == 20  # ignored reserved bits 21/22
    assert decode(frame(cid=0x117D5514))[0] is None  # anonymous
    assert decode(frame(cid=0x1063E814))[0] is None
    assert decode(frame(is_fd=True))[1] is None
    assert decode(frame(dlc=7))[1] is None
    assert decode(frame(data=bytes(8)))[1] is None
    assert decode(frame(is_extended_id=False))[0] is None
    s = NodeState()
    assert s.accept(0, d)[0] == 'FIRST_RX'
    _, d2, _ = decode(frame(tid=0, uptime=68))
    assert s.accept(1, d2) == ('HEARTBEAT', 1000, '')
    assert s.accept(1.1, d2)[0] == 'DUPLICATE' and s.last == 1
    assert not s.expire(3.999, 3) and s.expire(4, 3) and not s.expire(5, 3)
    assert s.accept(6, d2)[0] == 'RECOVERED' and s.faults == 1
    assert 'UPTIME_DECREASE' in s.accept(7, d)[2] if d['uptime_s'] < d2['uptime_s'] else True
    class MockBase:
        def __init__(self): self.commands = []
        def _write(self, command): self.commands.append(command)
        def close(self): self._write('C')
    probe = canable_bus_class(MockBase)()
    probe.set_bitrate(500000)
    probe.open()
    assert probe.commands == ['C', 'S6', 'M1', 'O']
    print('CANable command sequence test PASS (mock):', probe.commands)
    print('SELF-TEST PASS: synthetic decode, rollover, duplicate, timeout, recovery, restart. No hardware used.')


def canable_bus_class(base):
    """CANable SLCAN dialect, based on python-can 4.6.1's slcanBus.
    Official firmware commands: C, S6, M1, O. No data-frame TX.
    """
    class CANableSilentBus(base):
        def set_bitrate(self, bitrate, data_bitrate=None):
            if bitrate != 500000 or data_bitrate not in (None, 0):
                raise ValueError('This project uses 500 kbit/s Classic CAN only')
            self.close()
            self._write('S6')

        def open(self):
            self._write('M1')
            self._write('O')

        def send(self, *args, **kwargs):
            raise RuntimeError('CAN data transmission disabled in monitor')

    return CANableSilentBus


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--port', help='CANable SLCAN COM port, e.g. COM5')
    p.add_argument('--list-ports', action='store_true')
    p.add_argument('--self-test', action='store_true')
    p.add_argument('--expect', choices=['eps', 'both'], default='eps', help='eps for original single direction; both after firmware upgrade')
    p.add_argument('--timeout-ms', type=int, default=3000)
    p.add_argument('--slcan-mode', choices=['canable', 'lawicel'], default='canable', help='CANable M1/O or generic SLCAN L; both request silent mode')
    p.add_argument('--show-all', action='store_true', help='Print non-heartbeat traffic (always saved in CSV)')
    p.add_argument('--output', type=Path, help='CSV output path; must not already exist')
    a = p.parse_args()
    if a.self_test:
        test(); return
    if a.list_ports:
        from serial.tools.list_ports import comports
        for port in comports():
            print(f'{port.device}: {port.description} [{port.hwid}]')
        return
    if not a.port or a.timeout_ms <= 0:
        p.error('provide --port COMx and a positive --timeout-ms')
    import can
    from can.interfaces.slcan import slcanBus
    if can.__version__ != '4.6.1' and a.slcan_mode == 'canable':
        p.error('CANable compatibility adapter is pinned to python-can 4.6.1')
    bus_cls = canable_bus_class(slcanBus) if a.slcan_mode == 'canable' else slcanBus
    expected = {20} if a.expect == 'eps' else {10, 20}
    timeout = a.timeout_ms / 1000
    states = {n: NodeState() for n in NODES}
    path = a.output or Path(datetime.now().strftime('heartbeat_%Y%m%d_%H%M%S_%f.csv'))
    try:
        with bus_cls(channel=a.port, bitrate=500000,
                     tty_baudrate=115200, listen_only=True) as bus, path.open('x', encoding='utf-8-sig', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=FIELDS)
            writer.writeheader()
            start = monotonic()
            def log(event, now, node=None, msg=None, data=None, gap=None, note=''):
                row = dict(time_local=datetime.now().astimezone().isoformat(timespec='milliseconds'),
                           elapsed_ms=round((now-start)*1000, 3), event=event, note=note)
                if node is not None:
                    s = states[node]
                    row.update(node_id=node, node=NODES[node], state=s.state, rx_count=s.count,
                               fault_count=s.faults, age_ms='' if s.last is None else round((now-s.last)*1000, 3))
                if msg is not None:
                    row.update(can_id=f'0x{msg.arbitration_id:08X}', extended=int(msg.is_extended_id),
                               fd=int(msg.is_fd), remote=int(msg.is_remote_frame), error=int(msg.is_error_frame),
                               dlc=msg.dlc, raw_hex=bytes(msg.data).hex(' ').upper(), backend_timestamp_s=msg.timestamp)
                if data:
                    row.update(data)
                if gap is not None:
                    row['gap_ms'] = round(gap, 3)
                writer.writerow(row)
                f.flush()
                if event == 'OTHER' and not a.show_all:
                    return
                text = f"[{row['elapsed_ms']:10.1f} ms] {event:12} {row.get('node','-'):3} {row.get('can_id','')}"
                if msg is not None:
                    text += f" DLC={msg.dlc} DATA={row['raw_hex']}"
                if data:
                    text += f" uptime={data['uptime_s']}s H={HEALTH[data['health']]} M={MODE.get(data['mode'], 'RESERVED')} TID={data['transfer_id']}"
                if gap is not None:
                    text += f' gap={gap:.1f}ms'
                if node is not None:
                    text += f" state={row['state']} age={row['age_ms']}ms count={row['rx_count']} faults={row['fault_count']}"
                print(text + (f' | {note}' if note else ''), flush=True)
            print(f'python-can {can.__version__} | {a.port} | 500000 bit/s | listen-only requested ({a.slcan_mode}) | expected={a.expect}')
            print('Host timestamps only. CSV:', path.resolve(), '| Ctrl+C to stop')
            log('START', start, note=f'python-can={can.__version__};port={a.port};bitrate=500000;listen_only=requested;slcan_mode={a.slcan_mode};expected={a.expect};timeout_ms={a.timeout_ms}')
            try:
                while True:
                    msg = bus.recv(timeout=0.05)
                    now = monotonic()
                    for n, s in states.items():
                        if s.expire(now, timeout):
                            log('TIMEOUT', now, n, note='No accepted heartbeat at monitor; cause unknown')
                        elif n in expected and s.state == 'WAITING' and now-start >= timeout:
                            s.state = 'NOT_SEEN'
                            log('NOT_SEEN', now, n, note='No initial heartbeat; not counted as an observed outage')
                    if msg is None:
                        continue
                    n, data, reason = decode(msg)
                    if n is None:
                        log('OTHER', now, msg=msg)
                    elif data is None:
                        log('INVALID', now, n, msg, note=reason)
                    else:
                        event, gap, note = states[n].accept(now, data)
                        log(event, now, n, msg, data, gap, note)
            except KeyboardInterrupt:
                log('STOP', monotonic(), note='User stopped monitor')
            except Exception as exc:
                log('MONITOR_ERROR', monotonic(), note=repr(exc))
                raise
            finally:
                for n, s in states.items():
                    print(f'{NODES[n]}: {s.state}, accepted={s.count}, observed outages={s.faults}')
                print('CSV:', path.resolve())
    except (can.CanError, OSError, ValueError) as exc:
        p.exit(1, f'CAN/CSV error: {exc}\nCheck COM port, SLCAN firmware, exclusive access and file path.\n')


if __name__ == '__main__':
    main()
