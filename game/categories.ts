import {encrypt, CategoryKey, encryptCategoryName} from '../game/crypto'

export function getItems()
{
	return (Object.entries(categories) as [string, string[]][])
		.map(([_name, items]) => {
			// identify all items in this category by a single shared key
			const secret_key = CategoryKey.generate()
			return items.map((item) => ({
				label: item,
				token: encrypt(item, secret_key),
			}))
		})
		.flat(1)
		.sort(() => Math.random() - 0.5)
}

export function getCategories()
{
	return Promise.all(Object.entries(categories)
		.map(([name, items]) => encryptCategoryName(name, items)))
}

const categories =
{
	'colours':
	[
		'red',
		'orange',
		'yellow',
		'green',
		'blue',
		'purple',
		'brown',
		'grey',
	],

	'famous jacks':
	[
		'black',
		'white',
		'kerouac',
		'stratton',
		'nicholson',
		'harlow',
		'johnson',
		'mcbrayer',
	],

	'toronto subway stops':
	[
		'finch',
		'lawrence',
		'rosedale',
		'queen',
		'king',
		'union',
		'college',
		'bloor',
	],

	'odd numbers':
	[
		'1',
		'9',
		'3',
		'5',
		'11',
		'13',
		'7',
		'15',
	],

	'even numbers':
	[
		'10',
		'2',
		'12',
		'14',
		'4',
		'6',
		'16',
		'8',
	],

	'card games':
	[
		'uno',
		'bridge',
		'blackjack',
		'cribbage',
		'gin rummy',
		'spit',
		'poker',
		'president',
	],
}
