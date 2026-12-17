import fs from 'node:fs'
import path from 'node:path'
import ts from 'typescript'
import type { Plugin } from 'vite'

interface RawItem {
  id: string
  kind: 'section' | 'setting' | 'subtab'
  tab: string
  subTab?: string
  subTabLabel?: string
  title: string
  subtitle?: string
  targetSlug?: string
}

const VIRTUAL_ID = 'virtual:panel-search-index'
const RESOLVED_VIRTUAL_ID = '\0' + VIRTUAL_ID

function slugify(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
}

function readStringLiteral(node: ts.Node | undefined): string | undefined {
  if (!node) return undefined
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text.trim()
  }
  if (ts.isTemplateExpression(node)) {
    const head = node.head.text.replace(/\s*\(\s*$/, '').trim()
    return head || undefined
  }
  if (ts.isJsxExpression(node) && node.expression) {
    return readStringLiteral(node.expression)
  }
  return undefined
}

function extractTabComparison(expr: ts.Expression): { varName: string; value: string } | undefined {
  if (ts.isParenthesizedExpression(expr)) {
    return extractTabComparison(expr.expression)
  }
  if (ts.isBinaryExpression(expr) && (expr.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken || expr.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken)) {
    if (ts.isIdentifier(expr.left)) {
      const val = readStringLiteral(expr.right)
      if (val && (expr.left.text === 'subTab' || expr.left.text === 'domainTab')) {
        return { varName: expr.left.text, value: val }
      }
    }
  }
  return undefined
}

function collectButtonLabel(btn: ts.JsxElement, sf: ts.SourceFile): string {
  let out = ''
  const visit = (n: ts.Node) => {
    if (ts.isJsxText(n)) {
      out += ' ' + n.getText(sf)
      return
    }
    if (ts.isJsxSelfClosingElement(n)) {
      return
    }
    if (ts.isJsxElement(n)) {
      n.children.forEach(visit)
      return
    }
    if (ts.isJsxExpression(n) && n.expression) {
      const lit = readStringLiteral(n.expression)
      if (lit) out += ' ' + lit
      return
    }
    ts.forEachChild(n, visit)
  }
  btn.children.forEach(visit)
  return out
    .replace(/&amp;/g, '&')
    .replace(/\s*\(\s*\)/g, '')
    .replace(/\s+/g, ' ')
    .trim()
}

function parseAppTabMapping(appFile: string, srcRoot: string): Map<string, string> {
  const map = new Map<string, string>()
  if (!fs.existsSync(appFile)) return map
  const code = fs.readFileSync(appFile, 'utf8')
  const sf = ts.createSourceFile(appFile, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)

  const compToFile = new Map<string, string>()
  const visitImports = (n: ts.Node) => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier) && n.importClause?.namedBindings && ts.isNamedImports(n.importClause.namedBindings)) {
      const spec = n.moduleSpecifier.text
      if (spec.startsWith('@/features/')) {
        const resolved = path.join(srcRoot, spec.slice(2)) + '.tsx'
        for (const el of n.importClause.namedBindings.elements) {
          compToFile.set(el.name.text, resolved)
        }
      }
    }
    ts.forEachChild(n, visitImports)
  }
  visitImports(sf)

  const visitUsage = (n: ts.Node, activeTab?: string) => {
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
      let foundTab = activeTab
      const scanLeft = (ln: ts.Node) => {
        if (ts.isBinaryExpression(ln) && ln.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken && ts.isIdentifier(ln.left) && ln.left.text === 'tab') {
          const val = readStringLiteral(ln.right)
          if (val) foundTab = val
        }
        ts.forEachChild(ln, scanLeft)
      }
      scanLeft(n.left)
      visitUsage(n.right, foundTab)
      return
    }
    if ((ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) && ts.isIdentifier(n.tagName) && activeTab) {
      const file = compToFile.get(n.tagName.text)
      if (file) {
        map.set(file, activeTab)
      }
    }
    ts.forEachChild(n, (c) => visitUsage(c, activeTab))
  }
  visitUsage(sf, undefined)
  return map
}

function buildSearchIndex(webRoot: string): RawItem[] {
  const srcRoot = path.join(webRoot, 'src')
  const fileToTab = parseAppTabMapping(path.join(srcRoot, 'App.tsx'), srcRoot)
  const items: RawItem[] = []
  const seen = new Set<string>()

  const addItem = (item: Omit<RawItem, 'id'>) => {
    const cleanTitle = item.title.replace(/\s+/g, ' ').trim()
    if (!cleanTitle) return
    const key = `${item.tab}|${item.subTab ?? ''}|${item.kind}|${item.targetSlug ?? cleanTitle}`
    if (seen.has(key)) return
    seen.add(key)
    items.push({ ...item, id: key, title: cleanTitle })
  }

  for (const [filePath, tab] of fileToTab.entries()) {
    if (!fs.existsSync(filePath)) continue
    const code = fs.readFileSync(filePath, 'utf8')
    const sf = ts.createSourceFile(filePath, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)

    const subTabLabels = new Map<string, string>()
    const componentSubTab = new Map<string, string>()

    // Pass 1: discover sub-tab human labels & helper sub-components (e.g. PoliciesTab)
    const discoverPass = (n: ts.Node, curSub?: string) => {
      if (ts.isArrayLiteralExpression(n) && n.elements.length === 2) {
        const k = readStringLiteral(n.elements[0])
        const v = readStringLiteral(n.elements[1])
        if (k && v && /^[a-z0-9-]+$/.test(k) && v.length >= 2) {
          const hasTabCheck = new RegExp(`(?:subTab|domainTab)\\s*===\\s*['"]${k}['"]`).test(code)
          const hasTabMap = (code.includes('subTab') || code.includes('domainTab')) && code.includes('setSubTab')
          if (hasTabCheck || (hasTabMap && v !== v.toLowerCase())) {
            subTabLabels.set(k, v)
          }
        }
      }
      if (ts.isJsxElement(n) && ts.isIdentifier(n.openingElement.tagName) && n.openingElement.tagName.text === 'button') {
        for (const attr of n.openingElement.attributes.properties) {
          if (ts.isJsxAttribute(attr) && attr.name.text === 'onClick' && attr.initializer) {
            const initText = attr.initializer.getText(sf)
            const m = initText.match(/set(?:Sub|Domain)Tab\(['"]([a-z0-9-]+)['"]\)/)
            if (m) {
              const txt = collectButtonLabel(n, sf)
              if (txt && txt.length >= 2 && txt.length <= 48 && !subTabLabels.has(m[1])) {
                subTabLabels.set(m[1], txt)
              }
            }
          }
        }
      }
      if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
        const cmp = extractTabComparison(n.left)
        if (cmp) {
          discoverPass(n.right, cmp.value)
          return
        }
      }
      if (ts.isConditionalExpression(n)) {
        const cmp = extractTabComparison(n.condition)
        if (cmp) {
          discoverPass(n.whenTrue, cmp.value)
          discoverPass(n.whenFalse, curSub)
          return
        }
      }
      if (curSub && (ts.isJsxSelfClosingElement(n) || ts.isJsxOpeningElement(n)) && ts.isIdentifier(n.tagName)) {
        const tag = n.tagName.text
        if (tag.endsWith('Tab') && !componentSubTab.has(tag)) {
          componentSubTab.set(tag, curSub)
        }
      }
      ts.forEachChild(n, (c) => discoverPass(c, curSub))
    }
    discoverPass(sf)

    for (const [subID, subLabel] of subTabLabels.entries()) {
      addItem({
        kind: 'subtab',
        tab,
        subTab: subID,
        subTabLabel: subLabel,
        title: subLabel,
      })
    }

    // Pass 2: walk JSX extracting Card sections and labeled Input/Select/Toggle controls with enclosing subTab
    const getAttr = (el: ts.JsxOpeningLikeElement, name: string): string | undefined => {
      for (const prop of el.attributes.properties) {
        if (ts.isJsxAttribute(prop) && prop.name.text === name) {
          return readStringLiteral(prop.initializer)
        }
      }
      return undefined
    }

    const extractPass = (n: ts.Node, curSub?: string, curCard?: string) => {
      if (ts.isFunctionDeclaration(n) && n.name && componentSubTab.has(n.name.text)) {
        ts.forEachChild(n, (c) => extractPass(c, componentSubTab.get(n.name!.text), curCard))
        return
      }
      if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
        const cmp = extractTabComparison(n.left)
        if (cmp) {
          extractPass(n.right, cmp.value, curCard)
          return
        }
      }
      if (ts.isConditionalExpression(n)) {
        const cmp = extractTabComparison(n.condition)
        if (cmp) {
          extractPass(n.whenTrue, cmp.value, curCard)
          extractPass(n.whenFalse, curSub, curCard)
          return
        }
      }

      let nextCard = curCard
      if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n)) {
        const open = ts.isJsxElement(n) ? n.openingElement : n
        if (ts.isIdentifier(open.tagName)) {
          const tag = open.tagName.text
          const subLabel = curSub ? subTabLabels.get(curSub) : undefined
          if (tag === 'Card') {
            const title = getAttr(open, 'title')
            const subtitle = getAttr(open, 'subtitle')
            if (title) {
              nextCard = title
              addItem({
                kind: 'section',
                tab,
                subTab: curSub,
                subTabLabel: subLabel,
                title,
                subtitle,
                targetSlug: slugify(title),
              })
            }
          } else if (tag === 'Input' || tag === 'PasswordInput' || tag === 'Select' || tag === 'Textarea' || tag === 'ToggleRow') {
            const label = getAttr(open, 'label')
            const desc = getAttr(open, 'hint') ?? getAttr(open, 'description') ?? curCard
            if (label) {
              addItem({
                kind: 'setting',
                tab,
                subTab: curSub,
                subTabLabel: subLabel,
                title: label,
                subtitle: desc,
                targetSlug: slugify(label),
              })
            }
          }
        }
      }
      ts.forEachChild(n, (c) => extractPass(c, curSub, nextCard))
    }
    extractPass(sf)
  }

  return items
}

export function panelSearchIndexPlugin(webRoot: string): Plugin {
  return {
    name: 'panel-search-index',
    resolveId(id) {
      if (id === VIRTUAL_ID) return RESOLVED_VIRTUAL_ID
    },
    load(id) {
      if (id === RESOLVED_VIRTUAL_ID) {
        const items = buildSearchIndex(webRoot)
        return `export const DEEP_SEARCH_ITEMS = ${JSON.stringify(items)};`
      }
    },
    handleHotUpdate(ctx) {
      if (ctx.file.endsWith('.tsx')) {
        const mod = ctx.server.moduleGraph.getModuleById(RESOLVED_VIRTUAL_ID)
        if (mod) {
          ctx.server.moduleGraph.invalidateModule(mod)
        }
      }
    },
  }
}
