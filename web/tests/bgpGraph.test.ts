import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFileSync } from 'node:fs'
import { projectGraph } from '../app/lib/bgpGraph.ts'
import { fitGraphLabel, graphIdentityName, graphRelationshipLegend } from '../app/lib/bgpGraphPresentation.ts'
import { AtlasReader } from '../app/workers/atlas.ts'

const path = (asns: number[], graphEligible = true) => ({ origin: asns[0]!, asns, graphEligible, visibility: 'high' })
const relation = (from: number, to: number, value: string) => ({ from, to, relation: value, observed: true, inferred: value !== 'unknown' })
const sequence = (start: number, count: number) => Array.from({ length: count }, (_, index) => start + index)

function readableLayout(graph: ReturnType<typeof projectGraph>) {
  for (const a of graph.nodes) for (const b of graph.nodes) if (a.depth === b.depth && a.asn !== b.asn)
    assert(Math.abs(a.y - b.y) >= 76, 'a dense hop column must retain readable vertical separation')
  // A 12-character ASN label at 11px monospace fits inside this conservative
  // rectangle together with its circle and the label's baseline/descent.
  const boxes = graph.nodes.map(node => ({ left: node.x - 44, right: node.x + 44,
    top: node.y - 21, bottom: node.y + 46 }))
  for (let i = 0; i < boxes.length; i++) {
    const a = boxes[i]!
    for (const b of boxes.slice(i + 1)) assert(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top,
      'node circles and ASN labels must have distinct bounding boxes')
    assert(a.left >= 0 && a.top >= 0 && a.right <= graph.bounds.width && a.bottom <= graph.bounds.height,
      'world bounds must include every circle and complete ASN label')
  }
  const columns = new Map(graph.nodes.map(node => [node.depth, node.x]))
  for (const node of graph.nodes) assert.equal(node.x, columns.get(node.depth))
  const first = graph.nodes[0]
  if (first) for (const node of graph.nodes) assert.equal(node.x - first.x, (node.depth - first.depth) * 168)
}

test('the full protected set and longest bounded route retain distinct readable node bounds', () => {
  const dense = projectGraph(sequence(200, 23).map(asn => path([100, asn])), [], 100)
  assert.equal(dense.nodes.length, 24)
  assert.equal(dense.edges.length, 23)
  assert.equal(dense.omittedPathIndexes.length, 0)
  readableLayout(dense)
  const longest = projectGraph([path(sequence(0xffffffd0, 24))], [], 0xffffffd0)
  assert.equal(longest.nodes.length, 24)
  assert.equal(longest.edges.length, 23)
  readableLayout(longest)
})

test('a long observed route keeps its protected hops and a disclosed contiguous prefix', () => {
  const original = Object.freeze({ ...path(sequence(100, 40)), asns: Object.freeze(sequence(100, 40)) })
  const before = JSON.stringify(original)
  const graph = projectGraph([original], [], 100)
  assert.equal(graph.nodes.length, 24)
  assert.deepEqual(graph.routes[0]!.asns, sequence(100, 24))
  assert.equal(graph.routes[0]!.original, original)
  assert.deepEqual(graph.routes[0]!.originalPositions, sequence(0, 24))
  assert.equal(graph.routes[0]!.truncated, true)
  assert.equal(graph.truncated, true)
  assert.deepEqual(graph.truncatedTerminals, [123])
  assert.equal(graph.edges.length, 23)
  assert.equal(JSON.stringify(original), before)
})

test('every admitted route reserves its complete first two hops before filling long suffixes', () => {
  const graph = projectGraph([path(sequence(100, 40)), path([100, 800, 900, 901])], [], 100)
  assert.equal(graph.nodes.length, 24)
  assert.deepEqual(graph.routes[1]!.asns, [100, 800, 900])
  for (const asn of [100, 101, 102, 800, 900]) assert(graph.byId.has(asn))
  assert.equal(graph.routes[1]!.truncated, true)
})

test('a fourth distinct second-hop exit clips the suffix without losing protected nodes', () => {
  const graph = projectGraph([400, 401, 402, 403].map(exit => path([100, 200, 300, exit])), [], 100)
  assert.equal(graph.routes.length, 4)
  assert.deepEqual(graph.routes[3]!.asns, [100, 200, 300])
  assert.deepEqual(graph.edges.filter(edge => edge.from === 300).map(edge => edge.to), [400, 401, 402])
  assert.equal(graph.routes[3]!.original.asns[3], 403)
  assert.equal(graph.routes[3]!.truncated, true)
  assert(graph.truncatedTerminals.includes(300))
})

test('a missing intermediate hop never reconnects to an existing distant node', () => {
  const graph = projectGraph([path(sequence(100, 40)), path([100, 800, 900, 901, 105])], [], 100)
  assert(graph.byId.has(105))
  assert.deepEqual(graph.routes[1]!.asns, [100, 800, 900])
  assert(!graph.edges.some(edge => edge.from === 900 && edge.to === 105))
  assert(!graph.edges.some(edge => edge.routeIds.includes(1) && edge.to === 105))
})

test('prepends collapse only for display and edge endpoints retain actual original positions', () => {
  const original = path([100, 100, 200, 200, 300, 400])
  const graph = projectGraph([original], [], 100)
  assert.deepEqual(graph.routes[0]!.asns, [100, 200, 300, 400])
  assert.deepEqual(graph.routes[0]!.originalPositions, [0, 2, 4, 5])
  assert.deepEqual(graph.edges.map(edge => [edge.from, edge.to, edge.fromOriginalPosition, edge.toOriginalPosition]),
    [[100, 200, 1, 2], [200, 300, 3, 4], [300, 400, 4, 5]])
  assert.deepEqual(original.asns, [100, 100, 200, 200, 300, 400])
})

test('nonlinear, looping, reversed or unrelated-origin inputs do not become simple observed paths', () => {
  const graph = projectGraph([path([100, 200, 300], false), path([100, 200, 100]),
    { ...path([200, 100]), origin: 100 }, path([200, 300]),
    { ...path([100, 200]), segments: [{ type: 'set', asns: [100, 200] }] }], [], 100)
  assert.equal(graph.nodes.length, 0)
  assert.equal(graph.edges.length, 0)
})

test('missing, reversed and conflicting relationship rows stay unknown, while supported peer is explicit', () => {
  const graph = projectGraph([path([100, 200, 300, 400])], [
    relation(200, 100, 'transit_upstream'), relation(100, 300, 'peer'),
    relation(200, 300, 'peer'), relation(300, 400, 'customer'), relation(300, 400, 'peer'),
  ], 100)
  assert.deepEqual(graph.edges.map(edge => [edge.from, edge.to, edge.relation, edge.observed, edge.inferred]), [
    [100, 200, 'unknown', true, false], [200, 300, 'peer', true, true], [300, 400, 'unknown', true, false],
  ])
})

test('the relationship legend describes all five projection classes in their exact meanings', () => {
  const classes = ['transit_upstream', 'peer', 'customer', 'sibling', 'unknown']
  const route = path([100, 101, 102, 103, 104, 105])
  const graph = projectGraph([route], classes.slice(0, 4).map((value, index) => relation(100 + index, 101 + index, value)), 100)
  assert.deepEqual(graphRelationshipLegend.map(row => row.key), classes)
  assert.deepEqual(graph.edges.map(edge => edge.relation), classes)
  assert(graph.edges.slice(0, 4).every(edge => edge.observed && edge.inferred))
  assert.equal(graph.edges[4]!.inferred, false)
  assert.deepEqual(graph.routes[0]!.original, route)
})

test('evidenced graph labels prefer ASN name then organization and exports clip whole characters', () => {
  assert.equal(graphIdentityName({ asn: 100, name: '  Transit Name', organization: 'Holding Organization' }), 'Transit Name')
  assert.equal(graphIdentityName({ asn: 100, name: ' ', organization: 'Holding Organization' }), 'Holding Organization')
  assert.equal(graphIdentityName({ asn: 100, name: null, organization: ' ' }), undefined)
  assert.equal(graphIdentityName(), undefined)
  const measure = (label: string) => [...new Intl.Segmenter().segment(label)].length
  assert.equal(fitGraphLabel('AS13335', 8, measure), 'AS13335')
  assert.equal(fitGraphLabel('é🌐漢字', 3, measure), 'é🌐…')
  assert.equal(fitGraphLabel('Transit Name', 0, measure), '')
})

test('shared trunks merge only identical actual endpoint positions, never different prepend gaps', () => {
  const graph = projectGraph([path([100, 200, 300]), path([100, 100, 200, 300]), path([100, 200, 300])], [], 100)
  const first = graph.edges.filter(edge => edge.from === 100 && edge.to === 200)
  assert.equal(first.length, 2)
  assert.deepEqual(first[0]!.routeIds, [0, 2])
  assert.deepEqual(first[1]!.routeIds, [1])
  assert.notEqual(first[0]!.key, first[1]!.key)
  for (const edge of graph.edges) for (const routeId of edge.routeIds) {
    const raw = graph.routes[routeId]!.original.asns
    assert.equal(raw[edge.fromOriginalPosition], edge.from)
    assert.equal(raw[edge.toOriginalPosition], edge.to)
    assert.equal(edge.toOriginalPosition, edge.fromOriginalPosition + 1)
  }
})

test('protected-set overflow omits a whole route and exposes the omission', () => {
  const input = Array.from({ length: 12 }, (_, index) => path([100, 200 + index, 300 + index]))
  const graph = projectGraph(input, [], 100)
  assert.equal(graph.nodes.length, 23)
  assert.equal(graph.routes.length, 11)
  assert.deepEqual(graph.omittedPathIndexes, [11])
  assert.equal(graph.truncated, true)
})

test('projection layout and raw paths are independent of route-focus UI state', () => {
  const inputs = [path([100, 200, 300]), path([100, 400, 500])]
  const graph = projectGraph(inputs, [], 100)
  const before = JSON.stringify(graph.nodes)
  for (const active of [-1, 0, 1, 0]) {
    const emphasized = graph.nodes.filter(node => active === -1 || graph.routes[active]!.asns.includes(node.asn))
    assert(emphasized.length >= 3)
    assert.equal(JSON.stringify(graph.nodes), before)
  }
  assert.deepEqual(inputs.map(value => value.asns), [[100, 200, 300], [100, 400, 500]])
})

test('Go-produced synthetic graph24 release has twelve complete routes and exactly24 observed nodes', async () => {
  const fixture = JSON.parse(readFileSync(new URL('../../fixtures/bin/synthetic-graph24-via3.json', import.meta.url), 'utf8'))
  const stable = (value: any): string => value === null || typeof value !== 'object' ? JSON.stringify(value) : Array.isArray(value)
    ? `[${value.map(stable).join(',')}]` : `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stable(value[key])}`).join(',')}}`
  const files = new Map<string, Uint8Array>(fixture.objects.map((object: any) =>
    [`/_atlas/objects/${object.info.sha256}.via3`, new Uint8Array(Buffer.from(object.base64, 'base64'))]))
  files.set('/_atlas/current.json', new TextEncoder().encode(stable(fixture.pointer)))
  files.set(fixture.pointer.manifest_path, new TextEncoder().encode(stable(fixture.manifest)))
  const reader = new AtlasReader(async input => {
    const bytes = files.get(input)
    return new Response(bytes, { status: bytes ? 200 : 404, headers: { 'content-length': String(bytes?.length ?? 0) } })
  }, () => fixture.clock)
  try {
    const answer = await reader.lookup('AS424240')
    assert.deepEqual(answer, fixture.vectors.find((vector: any) => vector.q === 'AS424240').answer)
    assert.equal(answer.synthetic, true)
    const graph = projectGraph(answer.bgp.paths, answer.bgp.relationships, 424240)
    assert.equal(graph.nodes.length, 24)
    assert.equal(graph.edges.length, 23)
    assert.equal(graph.routes.length, 12)
    assert.equal(graph.truncated, false)
    readableLayout(graph)
    for (const edge of graph.edges) for (const routeId of edge.routeIds) {
      const route = graph.routes[routeId]!.original.asns
      assert.equal(route[edge.fromOriginalPosition], edge.from)
      assert.equal(route[edge.toOriginalPosition], edge.to)
      assert.equal(edge.toOriginalPosition, edge.fromOriginalPosition + 1)
      assert.equal(edge.relation, 'unknown')
    }
  } finally { reader.clear() }
})

test('visible intermediate names come only from bounded K8 identity reads from the lookup release', async () => {
  const fixture = JSON.parse(readFileSync(new URL('../../fixtures/bin/synthetic-graph24-via3.json', import.meta.url), 'utf8'))
  const stable = (value: any): string => value === null || typeof value !== 'object' ? JSON.stringify(value) : Array.isArray(value)
    ? `[${value.map(stable).join(',')}]` : `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stable(value[key])}`).join(',')}}`
  const files = new Map<string, { bytes: Uint8Array; kind: number }>(fixture.objects.map((object: any) =>
    [`/_atlas/objects/${object.info.sha256}.via3`, { bytes: Buffer.from(object.base64, 'base64'), kind: object.info.kind }]))
  files.set('/_atlas/current.json', { bytes: Buffer.from(stable(fixture.pointer)), kind: 0 })
  files.set(fixture.pointer.manifest_path, { bytes: Buffer.from(stable(fixture.manifest)), kind: 0 })
  const requests: number[] = []
  const reader = new AtlasReader(async input => {
    const object = files.get(input)
    requests.push(object?.kind ?? -1)
    return new Response(object?.bytes, { status: object ? 200 : 404, headers: { 'content-length': String(object?.bytes.length ?? 0) } })
  }, () => fixture.clock)
  try {
    const lookup = await reader.lookup('AS13335')
    assert.deepEqual(lookup.asns.map(row => row.asn), [13335])
    assert.deepEqual(lookup.bgp.paths[0]!.asns, [13335, 15169, 3356])
    requests.length = 0
    await assert.rejects(reader.graphNames([15169], '0'.repeat(64)), /release_changed/)
    await assert.rejects(reader.graphNames([15169, 15169], lookup.releaseId), /invalid_input/)
    await assert.rejects(reader.graphNames(Array.from({ length: 25 }, (_, index) => 15169 + index), lookup.releaseId), /invalid_input/)
    await assert.rejects(reader.graphNames(new Array<number>(1), lookup.releaseId), /invalid_input/)
    await assert.rejects(reader.graphNames([64512], lookup.releaseId), /invalid_input/)
    await assert.rejects(reader.graphNames([15169], lookup.releaseId, AbortSignal.abort()), /[Aa]bort/)
    assert.deepEqual(requests, [])
    assert.deepEqual(await reader.graphNames([15169, 3356], lookup.releaseId), [{ asn: 15169, label: 'Atlas Access' }])
    assert(requests.every(kind => kind === 8 || kind === 14))
    assert.deepEqual(lookup.asns.map(row => row.asn), [13335])
  } finally { reader.clear() }
})

import { missingGraphNames } from '../app/lib/bgpGraphPresentation.ts'

test('requests the origin and unnamed IPv4 route nodes, including entries with an empty identity', () => {
  const ids = new Map<number, string | undefined>([[13335, undefined], [15169, 'Google']])
  assert.deepEqual(missingGraphNames([13335, 6453, 15169, 6453], ids), [13335, 6453])
  assert.equal(missingGraphNames(Array.from({ length: 24 }, (_, i) => i + 1), new Map()).length, 24)
})
