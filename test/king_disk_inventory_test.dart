import 'dart:io';
import 'dart:convert';
import 'package:king_vpn/prefs_store.dart';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/main.dart';

void main() {
  late Directory root;

  setUp(() async {
    root = await Directory.systemTemp.createTemp('king-inventory-test-');
  });

  tearDown(() async {
    await resetGoldInventoryForTesting();
    SharedPreferences.setMockInitialValues({});
    if (await root.exists()) await root.delete(recursive: true);
  });

  test('appends unique identities and streams records', () async {
    final inventory = await KingDiskInventory.open(name: 'append', root: root);
    final added = await inventory.appendBatch([
      <String, Object?>{'key': 'endpoint-a', 'ip': '192.0.2.1', 'port': 443},
      <String, Object?>{'key': 'endpoint-b', 'ip': '192.0.2.2', 'port': 443},
      <String, Object?>{'key': 'endpoint-a', 'ip': '192.0.2.1', 'port': 443},
    ]);
    expect(added, 2);
    expect(await inventory.records().length, 2);
  });

  test('upserts one identity without losing other shard records', () async {
    final inventory = await KingDiskInventory.open(name: 'upsert', root: root);
    await inventory.upsertBatch([
      <String, Object?>{'key': 'endpoint-a', 'value': 'old'},
      <String, Object?>{'key': 'endpoint-b', 'value': 'keep'},
    ]);
    await inventory.upsertBatch([
      <String, Object?>{'key': 'endpoint-a', 'value': 'new'},
    ]);
    final records = await inventory.records().toList();
    expect(records, hasLength(2));
    expect(records.where((r) => r['value'] == 'old'), isEmpty);
    expect(records.where((r) => r['value'] == 'new'), hasLength(1));
    expect(records.where((r) => r['value'] == 'keep'), hasLength(1));
  });

  test('reopens after torn tail and retains later valid records', () async {
    final inventory = await KingDiskInventory.open(name: 'recover', root: root);
    await inventory.appendBatch([
      <String, Object?>{'key': 'first', 'value': 1},
    ]);
    final directory = Directory('${root.path}/king_inventory_recover');
    final shard = (await directory.list().where((e) => e is File).first) as File;
    await shard.writeAsString('{"version":1,"id":', mode: FileMode.append);
    final reopened = await KingDiskInventory.open(name: 'recover', root: root);
    expect(await reopened.records().length, 1);
    await reopened.appendBatch([
      <String, Object?>{'key': 'second', 'value': 2},
    ]);
    expect(await reopened.records().length, 2);
  });

  test('serializes concurrent writers opened as separate handles', () async {
    final first = await KingDiskInventory.open(name: 'concurrent', root: root);
    final second = await KingDiskInventory.open(name: 'concurrent', root: root);
    await Future.wait([
      first.appendBatch([<String, Object?>{'key': 'a', 'value': 1}]),
      second.appendBatch([<String, Object?>{'key': 'b', 'value': 2}]),
    ]);
    final reopened = await KingDiskInventory.open(name: 'concurrent', root: root);
    expect(await reopened.records().length, 2);
  });

  test('rejects missing and oversized record identities', () async {
    final inventory = await KingDiskInventory.open(name: 'validate', root: root);
    await expectLater(
      inventory.appendBatch([<String, Object?>{'ip': '192.0.2.1'}]),
      throwsArgumentError,
    );
    await expectLater(
      inventory.appendBatch([
        <String, Object?>{'key': List<String>.filled(4097, 'x').join()},
      ]),
      throwsArgumentError,
    );
  });

  test('gold inventories migrate legacy preferences to durable unbounded shards', () async {
    final goldRoot = Directory('${root.path}/gold');
    await goldRoot.create(recursive: true);
    SharedPreferences.setMockInitialValues({
      'gold_v1': jsonEncode({
        'ips': [['192.0.2.10', 18, 443, 1, 1]],
        'srv': [['vless://00000000-0000-0000-0000-000000000000@example.org:443', 25, 1, 1]],
        'dns': [['1.1.1.1', 10]],
        'scan': {'sni': ['example.org']},
        'day': '2026-11-30',
        'cnt': 7,
      }),
    });

    await resetGoldInventoryForTesting(root: goldRoot);
    await goldLoad();
    expect(goldInfo(), contains('IP تمیز: 1'));
    expect(goldInfo(), contains('سرور سالم: 1'));
    expect(await goldDnsList(), contains('1.1.1.1'));
    final prefs = await SharedPreferences.getInstance();
    expect(prefs.getString('gold_v1'), isNull);

    await goldSave();
    await resetGoldInventoryForTesting(root: goldRoot);
    await goldLoad();
    expect(goldInfo(), contains('IP تمیز: 1'));
    expect(goldInfo(), contains('سرور سالم: 1'));
    expect(await goldDnsList(), contains('1.1.1.1'));
  });

}
