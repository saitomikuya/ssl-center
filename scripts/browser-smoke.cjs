// Run only via scripts/test-ui.py against a disposable loopback service.
const assert = require('node:assert/strict')
const playwright = require('playwright')
const origin = process.env.TEST_URL
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/)
const api = origin + '/api/v1'
const browserName = process.env.TEST_BROWSER || 'chromium'
const pause = ms => new Promise(resolve => setTimeout(resolve, ms))

// Controlled slow checks against synthetic metadata. No SSH or Docker requests
// reach the disposable service, even if the UI sends an unexpected host ID.
async function checkHostStatus(page, button, reply) {
  const list = api + '/hosts'
  const status = list + '/*/refresh-status'
  const test = list + '/*/test'
  const stale = new Date(Date.now() - 26 * 3600000).toISOString()
  const current = new Date().toISOString()
  const real = (await (await page.request.get(list)).json()).data
  const rows = Array.from({ length: 7 }, (_, index) => ({
    ...real[index ? 1 : 0], id:index+1, name:index ? 'Server '+(index+1) : 'Local',
    caddy_enabled:true, caddy_status:'running', last_check_ok:true, last_check_msg:'previous',
    last_check_at:stale, updated_at:stale, can_refresh_status:true, deployment_count:1,
  }))
  Object.assign(rows[2], { caddy_enabled:false, caddy_status:'unknown', last_check_at:current })
  Object.assign(rows[3], { can_refresh_status:false, last_check_at:null, last_check_ok:null })
  Object.assign(rows[4], { can_refresh_status:false })
  let lists = 0
  const calls = []
  let finishAuto, finishManual
  const slow = new Promise(resolve => { finishAuto = resolve })
  const manual = new Promise(resolve => { finishManual = resolve })
  function update(id, changes) {
    const at = new Date().toISOString()
    return Object.assign(rows[id-1], { updated_at:at, last_check_at:at, last_check_msg:'recent-'+id }, changes)
  }
  const card = id => button(id === 1 ? /Local Host/ : new RegExp('Server ' + id))
  const text = (id, value) => card(id).getByText(value, {exact:true}).waitFor()
  await page.route(list, route => { lists++; return reply(route, rows) })
  await page.route(status, async route => {
    const req = route.request()
    const id = Number(new URL(req.url()).pathname.split('/').at(-2))
    calls.push(id)
    assert.equal(req.method(), 'POST')
    assert.ok(req.headers()['x-csrf-token'])
    await slow
    if (id === 6) return route.abort()
    return reply(route, update(id, id === 2 ? { caddy_status:'stopped' } : {}))
  })
  await page.route(test, async route => {
    await manual
    return reply(route, { ssh_ok:true, docker_ok:true, caddy_running:true,
      message:'manual-result-only', host:update(4, { last_check_ok:true }) })
  })
  try {
    await page.goto(origin + '/hosts')
    await text(1, '检测中')
    await text(1, 'Caddy 已启用')
    await text(3, '未启用 Caddy')
    await text(4, '未检测')
    await text(4, 'Caddy 已启用')
    await text(5, '上次正常')
    await card(2).click()
    await page.getByRole('heading', {name:'Server 2'}).waitFor()
    await text(6, '检测中')
    assert.deepEqual(calls.slice().sort(), [1,2,6], 'max three concurrent checks')
    finishAuto()
    await text(1, '在线')
    await text(1, 'Caddy 运行中')
    await text(2, 'Caddy 已停止')
    await text(6, '复检未完成')
    await text(7, '在线')
    assert.deepEqual(calls.slice().sort(), [1,2,6,7])
    await card(4).click()
    const started = page.waitForRequest(test)
    await button('测试连接').click()
    await started
    await card(2).click()
    await button('测试连接').waitFor()
    assert.equal(await button('测试连接').isEnabled(), true)
    finishManual()
    await text(4,'在线')
    await page.getByRole('heading', {name:'Server 2'}).waitFor()
    assert.equal(await page.getByText('manual-result-only').count(), 0)
    assert.equal(lists, 1, 'manual check must not re-fetch the list')
    for (const width of [320,390,768,1024,1440]) {
      await page.setViewportSize({width,height:960})
      if (width < 1024 && await button(/返回主机列表/).isVisible()) await button(/返回主机列表/).click()
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'host overflow '+width)
    }
    console.log(browserName, 'host checks: lazy status, bounded parallelism, failure, config, switching, widths passed')
  } finally {
    finishAuto()
    finishManual()
    await page.unroute(status)
    await page.unroute(test)
    await page.unroute(list)
  }
}

async function run(browser) {
  const guest = await browser.newPage()
  await guest.goto(origin + '/hosts')
  await guest.locator('#login-password').waitFor({ timeout: 9000 })
  assert.equal(await guest.getByRole('button', { name:/Local Host/ }).count(), 0)
  assert.equal(new URL(guest.url()).searchParams.get('redirect'), '/hosts')
  await guest.close()
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 }, locale: 'zh-CN' })
  const errors = []
  const calls = []
  const button = name => page.getByRole('button', { name, exact: typeof name === 'string' }).first()
  const visible = text => page.getByText(text, { exact: typeof text === 'string' }).filter({ visible:true }).first().waitFor()
  const focusInDialog = () => page.evaluate(() => !!document.activeElement?.closest('dialog[open]'))
  const reply = (route, data) => route.fulfill({ json: { ok: true, data } })
  page.setDefaultTimeout(9000)
  page.on('pageerror', e => errors.push(e.message))
  page.on('request', r => calls.push(new URL(r.url()).pathname))
  await page.route('**/*', r => r.request().url().startsWith(origin + '/') ? r.continue() : r.abort())
  await page.goto(origin + '/login')
  await page.locator('#login-password').fill(process.env.TEST_PASSWORD)
  await page.locator('button[type=submit]').click()
  await visible('巡检与待办')
  await button('关闭提示').click()
  const me = (await (await page.request.get(api+'/auth/me')).json()).data
  const headers = { 'X-CSRF-Token': me.csrf_token }
  const dns = await page.request.post(api+'/dns-credentials', {
    headers, data: { name: 'Test DNS', provider: 'cloudflare', api_token: 'synthetic-fixture-token' },
  })
  assert.ok(dns.ok(), 'create synthetic DNS credential')
  assert.ok((await page.request.put(api+'/settings', { headers, data: { renew_before_days: 24 } })).ok())
  await page.route('**/dns-credentials/*/zones?*', r => reply(r, {
    zones: [{ id: 'demo', name: 'example.test' }], matched_zone: 'example.test',
  }))
  await page.goto(origin + '/certificates')
  await visible('暂无匹配的证书')
  assert(!calls.includes('/api/v1/hosts') && !calls.includes('/api/v1/ca-accounts'))
  const create = button('新建证书')
  await create.focus()
  await page.keyboard.press('Enter')
  await page.locator('#cert-domain').waitFor()
  assert(await focusInDialog())
  for (let i = 0; i < 16; ++i) {
    await page.keyboard.press('Tab')
    assert(await focusInDialog())
  }
  await page.keyboard.press('Escape')
  await page.locator('dialog[open]').waitFor({ state: 'detached' })
  assert(await create.evaluate(el => el === document.activeElement), 'restore keyboard focus')
  await create.click()
  await page.locator('#cert-domain').fill('First.Example.Test')
  await page.getByLabel(/同时包含泛域名/).check()
  await page.locator('#cert-domain').fill('site1.example.test')
  await page.locator('#cert-sans').fill('site1.example.test,  WWW.example.test\nwww.example.test')
  await visible(/最终送签 3 个域名/)
  assert(!(await page.locator('dialog[open]').innerText()).includes('first.example.test'))
  await page.getByLabel(/继承全局续期阈值/).uncheck()
  await page.locator('#cert-renew-days').fill('366')
  for (const label of ['仅保存配置','创建并立即签发']) {
    await button(label).click()
    await visible(/续期提前天数须为/)
  }
  assert.equal(calls.filter(path => path === '/api/v1/certificates').length, 1)
  await page.getByLabel(/继承全局续期阈值/).check()
  await page.getByLabel(/开启每日定时自动续期/).uncheck()
  await button('仅保存配置').click()
  await visible('site1.example.test')
  const cert = (await (await page.request.get(api+'/certificates/1')).json()).data
  assert.equal(cert.renew_before_days, 24)
  assert.deepEqual(cert.sans, ['www.example.test', '*.site1.example.test'])
  await button('部署配置').click()
  await button('添加部署目标').click()
  await page.locator('dialog[open]').nth(1).waitFor()
  assert.equal(calls.filter(p => p === '/api/v1/certificates/1/deployments').length, 1)
  await page.keyboard.press('Escape')
  await page.waitForFunction(() => document.querySelectorAll('dialog[open]').length === 1)
  await visible('部署目标')
  await page.keyboard.press('Escape')
  await page.waitForFunction(() => !document.querySelector('dialog[open]'))
  console.log(browserName, 'certificate policy, SAN, dialog keyboard, nested Escape and request count passed')


  // A duplicate event followed by a gap must result in one reconciliation
  // from the last complete UTF-8 byte, even after switching history pages.
  const job = id => ({ id, certificate_id:1, status:id === 61 ? 'running' : 'success',
    trigger_type:'manual', started_at:'2026-12-12T10:00:00Z', current_stage:'save_cert', stages:[], logs:'' })
  const firstLine = '开头\n'
  const secondLine = '中间\n'
  const lastLines = '补齐\n结尾\n'
  const initial = Buffer.byteLength(firstLine)
  const delta = Buffer.byteLength(firstLine + secondLine)
  let offsets = []
  const pages = []
  await page.route('**/certificates/1/jobs?*', route => {
    const before = Number(new URL(route.request().url()).searchParams.get('before'))
    pages.push(before)
    return reply(route, Array.from({ length:before ? 11 : 50 }, (_,i) => job((before || 62)-1-i)))
  })
  await page.route('**/cert-jobs/61?*', route => {
    const start = Number(new URL(route.request().url()).searchParams.get('offset'))
    offsets.push(start)
    const data = start ? {status:'success', logs:lastLines} : { logs:firstLine }
    return reply(route, { ...job(61), ...data, log_offset:start })
  })
  await page.route('**/cert-jobs/61/stream?*', route => {
    const event = (line, offset) => 'event: log\ndata: ' + JSON.stringify({
      type:'log', job_id:61, status:'running', current_stage:'save_cert', log_line:line, offset,
    }) + '\n\n'
    const one = event(secondLine.trim(), delta)
    return route.fulfill({ contentType:'text/event-stream', body:one + one + event('缺口', delta + 100) })
  })
  await page.route('**/cert-jobs/1?*', route => reply(route, { ...job(1), logs:'历史任务\n' }))
  await page.locator('tr').filter({hasText:'site1.example.test'}).getByRole('button',{name:'详情',exact:true}).click()
  await button('签发进度与日志').click()
  await visible('任务已结束')
  const log = page.locator('dialog[open] pre').last()
  assert.equal((await log.textContent()).trim(), (firstLine + secondLine + lastLines).trim())
  assert.deepEqual(offsets, [0, delta])
  await button('加载更早任务').click()
  const history = page.getByLabel('选择签发任务')
  await history.selectOption('1')
  await visible('历史任务')
  assert.deepEqual(pages, [0,12])
  assert.equal((await log.textContent()).trim(), '历史任务')
  await page.keyboard.press('Escape')
  await page.waitForFunction(() => !document.querySelector('dialog[open]'))
  console.log(browserName, 'duplicate SSE event, missing UTF-8 lines, terminal sync and job cursor passed')

  await checkHostStatus(page, button, reply)

  let writes = 0
  let release
  const delayedSave = new Promise(resolve => { release = resolve })
  await page.route('**/hosts/*/caddy/caddyfile', async route => {
    const req = route.request()
    const id = Number(new URL(req.url()).pathname.split('/')[4])
    if (req.method() === 'PUT') {
      writes++
      const body = req.postDataJSON()
      assert.equal(id, 2)
      assert.equal(body.expected_sha256, 'baseline-2')
      assert.equal(body.expected_path, '/opt/caddy/Caddyfile')
      assert.equal(body.force, false)
      await delayedSave
      await reply(route, { reload_ok:true, write_ok:true, sha256:'new-hash', output:'ok' })
      return
    }
    if (id === 1) await pause(600)
    await reply(route, { host_id:id, content:'host-'+id, sha256:'baseline-'+id,
      mount_type:'dir', host_caddyfile_path:'/opt/caddy/Caddyfile' }).catch(() => {})
  })
  const first = page.waitForRequest('**/hosts/1/caddy/caddyfile')
  await page.goto(origin + '/hosts?hostId=1&tab=caddy')
  await first
  await button(/Server 2/).click()
  const editor = page.locator('.cm-content')
  await page.waitForFunction(() => document.querySelector('.cm-content')?.innerText.includes('host-2'))
  await pause(650)
  assert.equal((await editor.innerText()).trim(), 'host-2')
  await editor.click()
  await page.keyboard.press('End')
  await page.keyboard.type(' edit')
  await visible('未保存')
  await button('拉取线上').click()
  await visible('对比线上配置与草稿')
  await button('继续编辑草稿').click()
  await button(/保存并重载/).click()
  await editor.click()
  await page.keyboard.press('End')
  await page.keyboard.type(' later')
  await page.keyboard.press('ControlOrMeta+s')
  await pause(100)
  release()
  await visible(/后续改动仍为草稿/)
  assert.equal(writes, 1)
  assert.match(await editor.innerText(), /later/)
  await visible('未保存')
  await button(/Local/).click()
  await button('保留并切换').click()
  await page.waitForFunction(() => document.querySelector('.cm-content')?.innerText.includes('host-1'))
  await button(/Server 2/).click()
  await button('恢复草稿').click()
  await visible('对比线上配置与草稿')
  await button('继续编辑草稿').click()
  assert.match(await editor.innerText(), /later/)
  console.log(browserName, 'delayed host switch, re-pull, submit lock, later edit and draft recovery passed')

  page.on('dialog', d => d.accept())
  await page.getByRole('link', { name:'系统设置' }).click()
  await visible('存储用量与外部路径')
  await button('告警与投递').click()
  await visible('通知投递记录')
  await page.setViewportSize({ width: 320, height: 780 })
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  assert(!(await page.locator('#navigation').isVisible()))
  await button('打开导航').click()
  await page.locator('#navigation').waitFor()
  await page.keyboard.press('Escape')
  await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === '打开导航')
  await page.setViewportSize({ width: 1440, height: 960 })
  await page.route('**/auth/logout', r => r.abort(), { times:1 })
  await button('退出登录').click()
  await visible(/未能确认会话已撤销/)
  assert.ok((await page.request.get(api+'/auth/me')).ok())
  await button('退出登录').click()
  await page.locator('#login-password').waitFor()
  assert.equal((await page.request.get(api+'/auth/me')).status(), 401)
  assert.deepEqual(errors, [])
  console.log(browserName, 'mobile navigation, logout failure and verified revocation passed')
}
;(async () => {
  const browser = await playwright[browserName].launch({ headless:true, executablePath:process.env.BROWSER_PATH || undefined })
  try { await run(browser) } finally { await browser.close() }
})().catch(e => { console.error(e); process.exitCode = 1 })
