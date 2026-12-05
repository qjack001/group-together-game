import {defineConfig} from 'astro/config'

export default defineConfig({
	srcDir: '.',
	build: {inlineStylesheets: 'always'},
})
