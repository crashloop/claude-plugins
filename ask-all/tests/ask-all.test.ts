import { expect, test } from 'claude-code/testing'

const BAND = {
  plugin: 'ask-all', component: 'AbovePrompt', requestId: 'band', surface: 'terminal',
  viewport: { columns: 100, rows: 40 },
  props: { hasSurvey: false, isWorking: false, maxRows: 20, bodyColumns: 90,
    scroll: { offset: 0, bodyRows: 19 }, view: {} },
} as const

/** Stubs the engine beneath the plugin; returns the texts Submit sends. */
function world(on, specs: { description: string }[] = []) {
  const sent: string[] = []
  on('session.start', () => ({ cwd: '/work' }))
  on('tool.register', ($, e) => { specs.push(e.spec ?? e); return { value: undefined } })
  on('session.end', ($, e) => ({ sessionId: e.sessionId ?? 'x' }))
  on('prompt.submit', ($, e) => { sent.push(e.text); return { text: e.text } })
  on('ui.render', () => ({ type: 'Text', props: {}, children: ['engine'] }))
  return sent
}

const ask = ($, questions) =>
  $.tool.call({ tool: 'mcp__ask-all__ask', title: 'T', questions })

/** Opens a form through the tool and mounts the band. */
async function open($, questions) {
  await $.session.start({ surface: 'terminal', isInteractive: true, cwd: '/work' })
  await ask($, questions)
  return $.ui.mount(BAND)
}

const CHAIN = [
  { id: 's', label: 'S?', type: 'single', options: ['A', 'B'], recommended: 'A' },
  { id: 'c', label: 'C?', type: 'single', options: ['X'], recommended: 'X',
    showWhen: { id: 's', eq: 'A' } },
  { id: 'g', label: 'G?', type: 'single', options: ['Y'], recommended: 'Y',
    showWhen: { id: 'c', eq: 'X' } },
]

test('submits every shown answer', async ($, on) => {
  const sent = world(on)
  const ui = await open($, CHAIN)
  await ui.press({ key: 'submit' })
  for (const pair of ['"s": "A"', '"c": "X"', '"g": "Y"']) expect(sent[0]).toContain(pair)
})

test('drops hidden answers, grandchildren included', async ($, on) => {
  const sent = world(on)
  const ui = await open($, CHAIN)
  await ui.press({ key: 's:B' })
  expect(await ui.find({ key: 'c:X' })).toBeUndefined()
  expect(await ui.find({ key: 'g:Y' })).toBeUndefined()
  await ui.press({ key: 'submit' })
  expect(sent[0]).toContain('"s": "B"')
  expect(sent[0]).not.toContain('"c"')
  expect(sent[0]).not.toContain('"g"')
})

for (const reason of ['clear', 'resume', 'other'] as const) {
  const isKept = reason === 'other'
  test(`session end by ${reason} ${isKept ? 'keeps' : 'discards'} the form`, async ($, on) => {
    world(on)
    const ui = await open($, CHAIN)
    await $.session.end({ reason })
    await ui.unmount()
    const again = await $.ui.mount(BAND)
    expect((await again.find({ key: 'submit' })) !== undefined).toBe(isKept)
  })
}

const DETAILED = [
  { id: 's', label: 'S?', type: 'single', recommended: 'A', detail: 'about the question',
    options: [{ label: 'A', description: 'short', detail: 'line one\nline two' },
      { label: 'B', detail: 'about B' }, 'C'] },
  { id: 't', label: 'T?', type: 'text', detail: 'about the text' },
]
const labelOf = async (ui, key: string) => (await ui.find({ key }))?.props.label

test('no toggle without detail', async ($, on) => {
  world(on)
  const ui = await open($, [
    { id: 's', label: 'S?', type: 'single',
      options: [{ label: 'empty', detail: '' }, { label: 'blank', detail: '  \n' }, 'C'] }])
  for (const key of ['detail/s', 'detail/s/empty', 'detail/s/blank', 'detail/s/C'])
    expect(await ui.find({ key })).toBeUndefined()
})

for (const [key, text] of [['detail/s', 'about the question'],
  ['detail/s/A', 'line one\nline two'], ['detail/t', 'about the text']]) {
  test(`${key} opens and closes`, async ($, on) => {
    world(on)
    const ui = await open($, DETAILED)
    for (const isOpen of [false, true, false]) {
      expect(await labelOf(ui, key)).toBe(isOpen ? '▾ less' : '▸ more')
      expect((await ui.find({ type: 'Text', text })) !== undefined).toBe(isOpen)
      await ui.press({ key })
    }
  })
}

test('folds are independent', async ($, on) => {
  world(on)
  const ui = await open($, DETAILED)
  await ui.press({ key: 'detail/s/A' })
  await ui.press({ key: 'detail/s/B' })
  expect(await ui.find({ type: 'Text', text: 'line one\nline two' })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: 'about B' })).toBeDefined()
})

test('toggling keeps answers and a half-typed draft', async ($, on) => {
  const sent = world(on)
  const ui = await open($, DETAILED)
  await ui.input({ key: 't', text: 'draft', kind: 'change' })
  await ui.press({ key: 'detail/s/B' })
  await ui.press({ key: 'detail/t' })
  await ui.press({ key: 'submit' })
  expect(sent[0]).toContain('"s": "A"')
  expect(sent[0]).toContain('"t": "draft"')
})

test('strips control characters from detail', async ($, on) => {
  world(on)
  const ui = await open($, [{ id: 't', label: 'T?', type: 'text', detail: 'a\r\nb\u001b[31mc' }])
  await ui.press({ key: 'detail/t' })
  expect(await ui.find({ type: 'Text', text: 'a\nb[31mc' })).toBeDefined()
})

test('a new form starts closed', async ($, on) => {
  world(on)
  const ui = await open($, DETAILED)
  await ui.press({ key: 'detail/s' })
  await ask($, DETAILED)
  await ui.redraw()
  expect(await labelOf(ui, 'detail/s')).toBe('▸ more')
})

for (const detail of [5, ['a', 'b'], { a: 1 }, null]) {
  test(`ignores a detail of ${JSON.stringify(detail)}`, async ($, on) => {
    world(on)
    const ui = await open($, [{ id: 's', label: 'S?', type: 'single', detail,
      options: [{ label: 'A', detail }] }])
    expect(await ui.find({ key: 'submit' })).toBeDefined()
    expect(await ui.find({ key: 'detail/s' })).toBeUndefined()
  })
}

test('tells the model to list a parent before its follow-ups', async ($, on) => {
  const specs = []
  world(on, specs)
  await open($, CHAIN)
  expect(JSON.stringify(specs)).toContain('the parent must come before it')
})

test('tells the model to add detail by default', async ($, on) => {
  const specs = []
  world(on, specs)
  await open($, CHAIN)
  expect(JSON.stringify(specs)).toContain('Skip it only when the choice is self-explanatory')
})

test('a long description cannot squeeze the toggle', async ($, on) => {
  world(on)
  const ui = await open($, DETAILED)
  const boxes = await ui.findAll({ type: 'Box' })
  const holds = b => b.props?.flexShrink === 0 && b.children?.some(c => c.key === 'detail/s/A'
    || c.props?.key === 'detail/s/A')
  expect(boxes.some(holds)).toBe(true)
})
