import type { Register, RenderElement } from 'claude-code'

type Option = { label: string; description?: string; detail?: string }
type Question = {
  id: string
  label: string
  type: 'single' | 'multi' | 'text'
  options?: (string | Option)[]
  recommended?: string
  hint?: string
  detail?: string
  showWhen?: { id: string; eq: string }
}
type Answers = Record<string, string | string[]>
type Form = {
  title: string
  questions: Question[]
  answers: Answers
  openFolds: Set<string>
}

const TOOL_PATTERN = /^mcp__ask-all__ask$/
const OPTION_SCHEMA = {
  anyOf: [
    { type: 'string' },
    {
      type: 'object',
      required: ['label'],
      properties: {
        label: { type: 'string' },
        description: { type: 'string' },
        detail: { type: 'string' },
      },
    },
  ],
}
const SPEC = {
  name: 'ask',
  description:
    'Ask the user several questions at once in one form drawn above the prompt. ' +
    'Use instead of repeated AskUserQuestion calls when 3+ independent decisions are open. ' +
    'Each question: id, label, type (single|multi|text), options (single/multi: strings or ' +
    '{label, description} where description states the trade-off), recommended (single: ' +
    'preselected label), hint, showWhen {id, eq} to reveal it only after a parent answer ' +
    '(the parent must come before it), ' +
    'detail (question or option: longer plain text the user can expand). ' +
    'Add detail to every question or option that relies on context the user may not have in ' +
    'mind: what it affects, why it matters, what happens if it goes wrong, and what you found ' +
    'in the code. Skip it only when the choice is self-explanatory. Do not repeat the ' +
    'description. ' +
    'The call returns at once; the answers arrive as the NEXT USER MESSAGE as JSON {id: answer}. ' +
    'After calling, end your turn and wait. Do not ask the same questions again.',
  inputSchema: {
    type: 'object',
    required: ['questions'],
    properties: {
      title: { type: 'string' },
      questions: {
        type: 'array',
        minItems: 1,
        items: {
          type: 'object',
          required: ['id', 'label', 'type'],
          properties: {
            id: { type: 'string' },
            label: { type: 'string' },
            type: { type: 'string', enum: ['single', 'multi', 'text'] },
            options: { type: 'array', items: OPTION_SCHEMA },
            recommended: { type: 'string' },
            hint: { type: 'string' },
            detail: { type: 'string' },
            showWhen: {
              type: 'object',
              required: ['id', 'eq'],
              properties: { id: { type: 'string' }, eq: { type: 'string' } },
            },
          },
        },
      },
    },
  },
}

const optionsOf = (q: Question): Option[] =>
  (q.options ?? []).map(o => (typeof o === 'string' ? { label: o } : o))

/** Detail safe to draw: no control characters but newline and tab; '' if blank or not text. */
const detailOf = (item: { detail?: unknown }): string =>
  (typeof item.detail === 'string' ? item.detail : '')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '').trim()

/** Questions on screen: a follow-up needs its (earlier) parent shown and holding `eq`. */
function shownQuestions(f: Form): Question[] {
  const shown = new Set<string>()
  return f.questions.filter(q => {
    const w = q.showWhen
    if (w && !(shown.has(w.id) && f.answers[w.id] === w.eq)) return false
    shown.add(q.id)
    return true
  })
}

export const register: Register = on => {
  let host: { invalidate: () => void; submit: (text: string) => Promise<unknown> } | null = null
  let form: Form | null = null

  on('session.start', async ($, e, next) => {
    host = { invalidate: () => $.ui.invalidate('ui.render'), submit: text => $.prompt.submit({ text }) }
    await $.tool.register(SPEC)
    return next(e)
  })

  // A tool.call hook cannot wait for a human (its budget expires at once), so
  // the call returns immediately and Submit hands the answers over as a prompt.
  on('tool.call', { tool: TOOL_PATTERN }, ($, e) => {
    const input = e as unknown as { title?: string; questions: Question[] }
    const answers: Answers = {}
    for (const q of input.questions) if (q.type === 'single' && q.recommended) answers[q.id] = q.recommended
    form = {
      title: input.title ?? 'Questions',
      questions: input.questions,
      answers,
      openFolds: new Set(),
    }
    $.ui.invalidate('ui.render')
    return {
      result:
        'Form is open above the prompt. End your turn now and wait: the answers arrive as the ' +
        'next user message as JSON. Do not ask these questions again.',
    }
  })

  // /clear and resume keep this process, so the old conversation's form must go.
  on('session.end', async ($, e, next) => {
    const result = await next(e)
    if (e.reason === 'clear' || e.reason === 'resume') {
      form = null
      $.ui.invalidate('ui.render')
    }
    return result
  })

  function submit() {
    const f = form
    if (!f || !host) return
    form = null
    host.invalidate()
    const answers = Object.fromEntries(
      shownQuestions(f).filter(q => q.id in f.answers).map(q => [q.id, f.answers[q.id]]))
    void host.submit(`Answers to "${f.title}":\n\`\`\`json\n${JSON.stringify(answers, null, 2)}\n\`\`\``)
  }

  // ponytail: terminal band only; desktop needs a Pane hook, mobile has no Input.
  on('ui.render', { component: 'AbovePrompt' }, ($, e, next) => {
    if (!form || e.surface !== 'terminal' || e.props.hasSurvey) return next(e)
    const f = form
    const { Box, Text, Button, Input } = $.ui.resolve(e)
    const redraw = () => $.ui.invalidate('ui.render')

    /** `row` with a toggle at its end and, once open, the detail beneath; else `row` alone. */
    const withDetail = (key: string, item: { detail?: string }, row: RenderElement) => {
      const detail = detailOf(item)
      if (!detail) return row
      const isOpen = f.openFolds.has(key)
      return h(Box, { flexDirection: 'column' },
        h(Box, { flexDirection: 'row', gap: 1 },
          row,
          h(Box, { flexShrink: 0 }, h(Button, {
            key,
            plain: true,
            dimColor: true,
            label: isOpen ? '▾ less' : '▸ more',
            onPress: () => {
              if (!f.openFolds.delete(key)) f.openFolds.add(key)
              redraw()
            },
          }))),
        isOpen ? h(Box, { paddingLeft: 4 }, h(Text, { wrap: 'wrap' }, detail)) : null)
    }

    const optionRows = (q: Question) =>
      optionsOf(q).map(o => {
        const isMulti = q.type === 'multi'
        const picked = isMulti
          ? ((f.answers[q.id] as string[] | undefined) ?? []).includes(o.label)
          : f.answers[q.id] === o.label
        const mark = isMulti ? (picked ? '[x]' : '[ ]') : picked ? '(*)' : '( )'
        const rec = o.label === q.recommended ? ' (recommended)' : ''
        return withDetail(`detail/${q.id}/${o.label}`, o, h(Box, { flexDirection: 'row', gap: 1 },
          h(Button, {
            key: `${q.id}:${o.label}`,
            label: `${mark} ${o.label}${rec}`,
            onPress: () => {
              if (isMulti) {
                const set = new Set((f.answers[q.id] as string[] | undefined) ?? [])
                set.has(o.label) ? set.delete(o.label) : set.add(o.label)
                f.answers[q.id] = [...set]
              } else f.answers[q.id] = o.label
              redraw()
            },
          }),
          o.description ? h(Text, { dimColor: true, wrap: 'wrap' }, o.description) : null,
        ) as RenderElement)
      })

    const rows = shownQuestions(f).map(q =>
      h(Box, { flexDirection: 'column' },
        withDetail(`detail/${q.id}`, q, h(Text, { bold: true }, q.label,
          q.hint && q.type !== 'text'
            ? h(Text, { dimColor: true, bold: false }, `  ${q.hint}`)
            : null,
        ) as RenderElement),
        ...(q.type === 'text'
          ? [h(Input, {
              key: q.id,
              placeholder: q.hint,
              value: f.answers[q.id] as string | undefined,
              onInput: (v: string) => { f.answers[q.id] = v },
              onSubmit: (v: string) => { f.answers[q.id] = v; redraw() },
            })]
          : optionRows(q))))

    return h(Box, { flexDirection: 'column', gap: 1 },
      h(Text, { bold: true, underline: true }, f.title),
      ...rows,
      h(Button, { key: 'submit', label: 'Submit answers', onPress: submit })) as RenderElement
  })
}
