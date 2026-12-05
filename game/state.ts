import {combine, compare, decryptCategoryName, SecretCategory} from '../game/crypto'

export interface GameState
{
	selected: HTMLButtonElement | false
	categories: SecretCategory[]
}

export async function merge(button: HTMLButtonElement, state: GameState)
{
	if (state.selected === false)
	{
		// if nothing is currently selected, select this button
		return select(button, state)
	}
	else if (state.selected === button)
	{
		// if you click the currently selected button again, un-select it.
		return deselect(button, state)
	}

	// there's a currently selected button and its _not_ the button that
	// was just clicked! lets try and merge them!
	const first = getData(state.selected)
	const second = getData(button)
	const match = compare(
		combine(first.token, second.label),
		combine(second.token, first.label),
	)

	if (match) {
		mergeTiles(button, state.selected)
		await checkCompletion(state.categories)
	}

	return deselect(button, state)
}

function mergeTiles(a: HTMLButtonElement, b: HTMLButtonElement)
{
	a.innerText += `, ${b.innerText}`
	a.dataset.count = `${(Number.parseInt(a.dataset.count) + Number.parseInt(b.dataset.count))}`
	b.classList.add('removed')
	b.disabled = true
}

async function checkCompletion(categories: SecretCategory[])
{
	const completed = document.querySelector('button[data-count="8"]:not(.completed)') as HTMLButtonElement
	const labels = `${completed?.innerText}`.split(', ')

	if (!completed || labels.length != 8)
	{
		return
	}

	for (const category of categories)
	{
		const name = await decryptCategoryName(category, labels)
		if (name)
		{
			completed.innerText = name
			completed.classList.add('completed')
			return
		}
	}
}

function select(button: HTMLButtonElement, state: GameState)
{
	button.classList.add('selected')
	state.selected = button
}

function deselect(button: HTMLButtonElement, state: GameState)
{
	if (state.selected)
	{
		state.selected.classList.remove('selected')
	}

	button.classList.remove('selected')
	state.selected = false
}

function getData(button: HTMLButtonElement)
{
	return {
		label: button.getAttribute('aria-label'),
		token: button.getAttribute('data-token'),
	}
}
