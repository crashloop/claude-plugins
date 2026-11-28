"""Tests of the storage parsers (parsers/storage.py) on made-up probe output."""
import pytest

import facts
from conftest import fixture_text, parse_sections, section

GIB = 1024 ** 3


def parse(probe, name=None, *, target='host'):
    return parse_sections([section(probe, fixture_text(name or probe), target=target)])


def data(fs, fid):
    fact = fs.get(fid)
    assert fact is not None, fid
    return fact['data']


def notes(fs, scope, probe):
    return data(fs, f'coverage:{scope}/{probe}')['notes']


def test_mounts_findmnt_gives_mounts_and_filesystems():
    fs = parse('base.mounts')
    assert data(fs, 'mount:web//') == {'source': '/dev/md2', 'fstype': 'ext4',
                                       'options': 'rw,relatime'}
    assert data(fs, 'mount:web//proc')['fstype'] == 'proc'
    assert data(fs, 'filesystem:web//boot') == {
        'source': '/dev/md0', 'fstype': 'ext4', 'size': 1011672 * 1024,
        'used': 151268 * 1024, 'avail': 791700 * 1024, 'inodes': 65536, 'inodes_used': 350}
    shared = data(fs, 'filesystem:web//srv/shared data')
    assert shared['size'] == 1952448512 * 1024
    assert shared['inodes'] is None and shared['inodes_used'] is None
    assert fs.get('filesystem:web//proc') is None


def test_findmnt_json_and_proc_mounts_give_the_same_ids():
    json_fs = parse('base.mounts')
    proc_fs = parse('base.mounts', 'base.mounts.proc')
    assert [i for i, _ in json_fs.of_type('mount')] == [i for i, _ in proc_fs.of_type('mount')]
    for fid, fact in json_fs.of_type('mount'):
        assert proc_fs.get(fid)['data'] == fact['data']


def test_space_unsupported_keeps_mounts():
    fs = parse('base.mounts', 'base.mounts.proc')
    assert len(fs.of_type('mount')) == 4
    assert fs.of_type('filesystem') == []
    assert any('space unsupported' in n for n in notes(fs, 'web', 'base.mounts'))


def test_mounts_in_a_container_use_its_scope():
    fs = parse('base.mounts', 'base.mounts.proc', target='container:app')
    assert fs.get('mount:web/app//boot') is not None


def test_a_path_mounted_twice_keeps_the_last_mount():
    text = '## mounts\n/dev/sda1 /mnt ext4 rw 0 0\ntmpfs /mnt tmpfs rw 0 0\n'
    fs = parse_sections([section('base.mounts', text)])
    assert data(fs, 'mount:web//mnt')['fstype'] == 'tmpfs'
    assert notes(fs, 'web', 'base.mounts') == ['stacked mounts: the last one kept']


def test_blockdev_gives_disks_with_children():
    fs = parse('base.blockdev')
    sda = data(fs, 'disk:web/sda')
    assert sda['size'] == 4000787030016 and sda['rotational'] is True
    assert (sda['model'], sda['serial']) == ('EXAMPLE HDD 4T', 'EX0001')
    assert [c['name'] for c in sda['children']] == ['sda1', 'md0']
    assert sda['children'][1] == {'name': 'md0', 'type': 'raid1', 'size': 34325135360,
                                  'fstype': 'ext4', 'mountpoint': '/boot', 'parent': 'sda1'}
    nvme = data(fs, 'disk:web/nvme0n1')
    assert nvme['size'] == 512110190592 and nvme['rotational'] is False
    assert nvme['children'] == []
    assert fs.get('disk:web/loop0') is None


def test_blockdev_without_json_is_noted():
    text = 'NAME KNAME TYPE SIZE ROTA MODEL\nsda  sda   disk 1000 1    X\n'
    fs = parse_sections([section('base.blockdev', text)])
    assert fs.of_type('disk') == []
    assert notes(fs, 'web', 'base.blockdev') == ['lsblk without JSON not parsed']


def test_smart_healthy_ata_disk():
    smart = data(parse('storage.smart'), 'disk:web/sda')['smart']
    assert smart == {'state': 'read', 'health': 'passed', 'power_on_hours': 42345,
                     'reallocated': 0, 'pending': 0, 'uncorrectable': 0, 'temperature': 33,
                     'errors': 0, 'self_test': 'Completed without error'}


def test_smart_pending_and_reallocated_counts():
    smart = data(parse('storage.smart'), 'disk:web/sdb')['smart']
    assert smart['health'] == 'failed'
    assert (smart['reallocated'], smart['pending'], smart['uncorrectable']) == (2048, 16, 8)
    assert smart['power_on_hours'] == 52011
    assert smart['temperature'] == 41
    assert smart['errors'] == 12
    assert smart['self_test'] == 'Completed: read failure'


def test_smart_disk_in_standby_is_noted_not_failed():
    fs = parse('storage.smart')
    assert data(fs, 'disk:web/sdc')['smart'] == {'state': 'standby'}
    assert notes(fs, 'web', 'storage.smart') == ['disk in standby: SMART not read']
    assert fs.errors == []


def test_smart_nvme_reads_the_health_log():
    smart = data(parse('storage.smart'), 'disk:web/nvme0n1')['smart']
    assert smart == {'state': 'read', 'health': 'passed', 'power_on_hours': 12345,
                     'reallocated': None, 'pending': None, 'uncorrectable': None,
                     'temperature': 36, 'errors': 3, 'media_errors': 0, 'self_test': None}


def test_smart_merges_with_blockdev():
    fs = parse_sections([section('base.blockdev', fixture_text('base.blockdev')),
                         section('storage.smart', fixture_text('storage.smart'))])
    fact = fs.get('disk:web/sda')
    assert fact['data']['size'] == 4000787030016
    assert fact['data']['smart']['health'] == 'passed'
    assert fact['src']['probes'] == ['base.blockdev', 'storage.smart']


def test_smart_without_support_is_unavailable():
    text = '## vda\nsmartctl 7.3\n\n/dev/vda: Unable to detect device type\n'
    fs = parse_sections([section('storage.smart', text)])
    assert data(fs, 'disk:web/vda')['smart'] == {'state': 'unavailable'}


def test_mdstat_gives_arrays():
    fs = parse('storage.mdstat')
    md2 = data(fs, 'array:web/md2')
    assert md2 == {'level': 'raid1', 'state': 'active', 'size': 3904786432 * 1024,
                   'devices': [{'name': 'sdb3', 'state': 'active'},
                               {'name': 'sda3', 'state': 'active'}],
                   'degraded': False, 'sync': {'action': 'resync', 'percent': 8.5}}
    md1 = data(fs, 'array:web/md1')
    assert md1['devices'] == [{'name': 'sdc2', 'state': 'spare'},
                              {'name': 'sdb2', 'state': 'faulty'},
                              {'name': 'sda2', 'state': 'active'}]
    assert md1['sync'] == {'action': 'resync', 'status': 'DELAYED'}
    assert md1['degraded'] is True


def test_mdstat_without_md_driver_gives_nothing():
    fs = parse_sections([section('storage.mdstat',
                                 'no /proc/mdstat: the md driver is not loaded\n')])
    assert fs.of_type('array') == []


def test_md_detail_gives_detail_and_kernel_lines():
    fs = parse('storage.md_detail')
    md2 = data(fs, 'array:web/md2')
    assert md2['detail']['state'] == 'clean, resyncing'
    assert md2['detail']['raid_devices'] == 2
    assert md2['detail']['uuid'] == '0a1b2c3d:4e5f6071:8293a4b5:c6d7e8f9'
    assert md2['detail']['members'][1] == {'number': 1, 'raid_device': 1,
                                           'state': 'active sync', 'device': '/dev/sdb3'}
    assert md2['kernel_lines'] == ['[Thu Nov 27 08:13:44 2026] md: resync of RAID array md2']
    assert len(data(fs, 'array:web/md0')['kernel_lines']) == 2
    check = data(fs, 'check:web/storage.md_detail')
    assert check['count'] == 2
    assert [i['part'] for i in check['items']] == ['kernel', 'kernel']
    assert 'raid6' in check['items'][0]['text'] and 'md9' in check['items'][1]['text']


def test_md_detail_error_sends_its_kernel_lines_to_the_check():
    text = ('## detail md5\nmdadm: cannot open /dev/md5: Permission denied\n'
            '## kernel\n[Thu Nov 27 08:00:00 2026] md: md5 stopped.\n')
    fs = parse_sections([section('storage.md_detail', text)])
    assert fs.of_type('array') == []
    assert data(fs, 'check:web/storage.md_detail')['count'] == 1


def test_raid1_with_a_removed_disk_is_degraded():
    fs = parse_sections([section('storage.mdstat', fixture_text('storage.mdstat')),
                         section('storage.md_detail', fixture_text('storage.md_detail'))])
    md0 = data(fs, 'array:web/md0')
    assert md0['degraded'] is True
    assert md0['devices'] == [{'name': 'sda1', 'state': 'active'}]
    assert md0['detail']['state'] == 'clean, degraded'
    assert md0['detail']['members'][1] == {'number': None, 'raid_device': 1,
                                           'state': 'removed', 'device': None}
    assert fs.get('array:web/md0')['src']['probes'] == ['storage.md_detail', 'storage.mdstat']


def test_lvm_gives_volume_groups():
    fs = parse('storage.lvm')
    assert data(fs, 'lvm:web/vg0') == {
        'size': 3000000000000, 'free': 1000000000000,
        'pvs': [{'name': '/dev/md3', 'size': 3000000000000, 'free': 1000000000000}],
        'lvs': [{'name': 'data', 'size': 1999998976000, 'attr': '-wi-ao----'},
                {'name': '[lvol0_pmspare]', 'size': 1024000, 'attr': 'ewi-------'}]}
    assert notes(fs, 'web', 'storage.lvm') == ['physical volume in no volume group']


def test_lvm_bad_row_raises():
    text = '## volume groups\n  VG #PV #LV #SN Attr VSize VFree\n  vg0 1 1 0 wz--n- big 0\n'
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('storage.lvm', text)])
    assert err.value.line == 3


def test_swap_gives_metric_and_host_swap_bytes():
    fs = parse('storage.swap')
    assert data(fs, 'metric:web/swap') == {'name': 'swap', 'values': {
        'total_bytes': 17809400 * 1024, 'free_bytes': 17808376 * 1024,
        'devices': [{'name': '/dev/md1', 'size': 16760828 * 1024, 'used': 1024 * 1024},
                    {'name': '/swap file', 'size': 1048572 * 1024, 'used': 0}],
        'fstab': ['/dev/md1', '/swap file']}}
    assert data(fs, 'host:web')['swap_bytes'] == 17809400 * 1024


def test_swap_without_meminfo_sums_devices():
    text = ('## swaps\nFilename Type Size Used Priority\n/dev/sda2 partition 1000 10 -2\n'
            '## meminfo\n## fstab\n')
    fs = parse_sections([section('storage.swap', text)])
    assert data(fs, 'host:web')['swap_bytes'] == 1000 * 1024
    assert data(fs, 'metric:web/swap')['values']['free_bytes'] == 990 * 1024


def test_du_gives_folder_sizes():
    fs = parse('deep.du')
    assert data(fs, 'dir_size:web//') == {'bytes': 104857600 * 1024}
    assert data(fs, 'dir_size:web//var/lib') == {'bytes': 41943040 * 1024}
    assert data(fs, 'dir_size:web//var/lib/docker/overlay2') == {'bytes': 31457280 * 1024}
    assert data(fs, 'dir_size:web//srv/app data') == {'bytes': 2048 * 1024}
    assert fs.get('dir_size:web//home') is None


def test_du_deeper_start_wins():
    fs = parse('deep.du')
    assert data(fs, 'dir_size:web//srv') == {'bytes': 10485761 * 1024}
    assert data(fs, 'dir_size:web//var/lib/docker') == {'bytes': 41943040 * 1024}


def test_du_row_without_tab_raises():
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('deep.du', '## start /\n12 var\n')])
    assert err.value.line == 2
