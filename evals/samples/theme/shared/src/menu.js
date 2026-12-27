/** Opens and closes the menu on small screens. */
export function setUpMenu(root = document) {
  const button = root.querySelector('[data-menu-button]')
  const menu = root.querySelector('[data-menu]')
  if (!button || !menu) return

  const show = open => {
    button.setAttribute('aria-expanded', String(open))
    menu.hidden = !open
  }

  button.addEventListener('click', () => show(menu.hidden))
  root.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !menu.hidden) {
      show(false)
      button.focus()
    }
  })
  show(false)
}

setUpMenu()
