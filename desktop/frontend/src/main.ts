import { mount } from 'svelte'
import './style.css'
import App from './App.svelte'

// ?mock: a fake backend, for the UI in a plain browser (dev builds only)
if (import.meta.env.DEV && new URLSearchParams(location.search).has('mock')) {
  const { installMock } = await import('./lib/mock')
  installMock()
}

export default mount(App, { target: document.getElementById('app')! })
