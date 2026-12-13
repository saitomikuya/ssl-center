import { nextTick, onBeforeUnmount, ref, shallowRef, watch } from 'vue'

export const toastTarget = shallowRef<HTMLElement>()
const stack: HTMLDialogElement[] = []
let priorOverflow = ''

// Native modal dialogs keep the rest of the document inert, including
// teleported drawers. Only the top dialog receives the browser's cancel event.
export function useDialog(open: () => boolean, close: () => void) {
  const dialog = ref<HTMLDialogElement>()
  let returnTo: HTMLElement | null = null
  const controls = () =>
    Array.from(dialog.value?.querySelectorAll<HTMLElement>(
      'a[href],button:not(:disabled),input:not(:disabled),select:not(:disabled),textarea:not(:disabled),[tabindex],[contenteditable="true"]',
    ) ?? []).filter((el) => el.tabIndex >= 0 && el.getClientRects().length && !el.closest('[inert]'))

  function trap(event: KeyboardEvent) {
    if (event.key !== 'Tab' || event.defaultPrevented || stack.at(-1) !== dialog.value) return
    const items = controls()
    const current = items.indexOf(document.activeElement as HTMLElement)
    // WebKit can skip buttons and links when full keyboard access is off.
    // Move explicitly so the next target can never be browser chrome.
    event.preventDefault()
    if (!items.length) return
    const next = current < 0 ? (event.shiftKey ? items.length - 1 : 0)
      : (current + (event.shiftKey ? -1 : 1) + items.length) % items.length
    items[next].focus()
  }
  function cancel(event: Event) {
    event.preventDefault()
    if (stack.at(-1) === dialog.value) close()
  }
  function hide() {
    const el = dialog.value
    if (!el || !stack.includes(el)) return
    const top = stack.at(-1) === el
    stack.splice(stack.indexOf(el), 1)
    toastTarget.value = stack.at(-1)
    el.close()
    if (stack.length === 0) document.body.style.overflow = priorOverflow
    if (top && returnTo?.isConnected) returnTo.focus({ preventScroll: true })
    returnTo = null
  }
  watch(open, async (visible) => {
    if (!visible) { hide(); return }
    await nextTick()
    const el = dialog.value
    if (!el || !open() || el.open) return
    returnTo = document.activeElement as HTMLElement
    if (!stack.length) {
      priorOverflow = document.body.style.overflow
      document.body.style.overflow = 'hidden'
    }
    stack.push(el)
    el.showModal()
    toastTarget.value = el
    const items = controls()
    const initial = items.find((item) => item.matches('[autofocus],input:not([type="checkbox"]),textarea,select,[data-initial-focus]'))
    ;(initial || items[0])?.focus({ preventScroll: true })
  }, { immediate: true })
  onBeforeUnmount(hide)
  return { dialog, trap, cancel }
}
