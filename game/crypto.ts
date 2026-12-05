import {bls12_381} from '@noble/curves/bls12-381.js'

/**
 * JavaScript's native Web Crypto API does not include a homomorphic encryption
 * option, so below implements a minimal (and not rigorusly secure) API for doing
 * so. This allows items to embed a secret catagory key which cannot be seen
 * plainly (since it is mixed with the hashed item itself). However, the hash can
 * be homomorphically "mixed" with another item label (and the reciprocal item's
 * has mixed with the original item's label) to compare and determine if they share
 * the same secret catagory key.
 * 
 * For example, pretend these square brakets repersent some unparsable encrypted
 * string, which is made up of the two internal values:
 * 
 *             [blue, colour],    [red, colour],   [dog, pet]
 * 
 * The label is known publically, but the category is not. However, since the
 * strategy is communitive, we can combine them to test for category-equality
 * without exposing the category itself:
 * 
 *               [blue, colour],   [red, colour] 

 *         red + [blue, colour],   blue +  [red, colour]
 * 
 *         [red, blue, colour]  ==  [blue, red, colour]
 * 
 * Whereas differing categories will not produce matching sets:
 * 
 *         [red, dog, pet]  ==/==  [dog, red, colour]
 */

// BLS12-381 provides two elliptic-curve groups (G1 and G2)
// and a bilinear pairing that maps their elements into Gt.
// see: https://paulmillr.com/noble/
const {G1, G2} = bls12_381
const {Fp12} = bls12_381.fields

const encoder = new TextEncoder()

// An encrypted item contains one point from each group.
interface Token
{
	readonly g1: ReturnType<typeof G1.hashToCurve>
	readonly g2: ReturnType<typeof G2.hashToCurve>
}
export type SerializedToken = string
export type Combined = ReturnType<typeof bls12_381.pairing>


// Scalar field order for BLS12-381.
const ORDER = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n

// A category key is a random scalar known only to the
// person who creates the category associations.
export class CategoryKey
{
	private constructor(private readonly scalar: bigint) {}
	
	get value(): bigint
	{
		return this.scalar
	}

	static generate(): CategoryKey
	{
		const bytes = new Uint8Array(32)
		while (true)
		{
			crypto.getRandomValues(bytes)

			// Restrict to 255 bits, then reject out-of-range values.
			bytes[0] &= 0x7f
			const scalar = BigInt('0x' + Array.from(bytes)
				.map((b) => b.toString(16).padStart(2, '0'))
				.join(''))

			if (scalar > 0n && scalar < ORDER)
			{
				return new CategoryKey(scalar)
			}
		}
	}
}

/**
 * Associate a public item with a secret category key:
 *     T(item, category) = (H1(item)^k, H2(item)^k)
 */
export function encrypt(item: string, key: CategoryKey): SerializedToken
{
	const hash = hashItem(item)

	return serializeToken({
		g1: hash.g1.multiply(key.value),
		g2: hash.g2.multiply(key.value),
	})
}

/**
 * Combine an encrypted item with another public item.
 * 
 * We use two pairings, one in each direction:
 *     e(H1(a)^k, H2(b)) * e(H1(b), H2(a)^k)
 * 
 * Bilinearity means that both terms contain the same
 * category exponent, thus their product is independent of
 * the order of a and b.
 */
export function combine(serializedToken: SerializedToken, item: string): Combined
{
	const hash = hashItem(item)
	const token = deserializeToken(serializedToken)

	const forward = bls12_381.pairing(token.g1, hash.g2)
	const reverse = bls12_381.pairing(hash.g1, token.g2)

	return Fp12.mul(forward, reverse)
}

/**
 * Compare two combined results.
 */
export function compare(a: Combined, b: Combined): boolean
{
	return Fp12.eql(a, b)
}

function serializeToken(token: Token): SerializedToken
{
	const g1 = toBase64(token.g1.toBytes(true))
	const g2 = toBase64(token.g2.toBytes(true))
	return `${g1} ${g2}`
}

function deserializeToken(serialized: SerializedToken): Token
{
	const [g1, g2] = serialized.split(' ')
	return {
		g1: G1.Point.fromBytes(fromBase64(g1)),
		g2: G2.Point.fromBytes(fromBase64(g2)),
	}
}

function hashItem(item: string)
{
	const input = encoder.encode('label:' + item)
	return {
		g1: G1.hashToCurve(input),
		g2: G2.hashToCurve(input),
	}
}

function toBase64(bytes: Uint8Array)
{
	return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''))
}

function fromBase64(value: string)
{
	return Uint8Array.from(atob(value), (char) => char.charCodeAt(0))
}


export type SecretCategory = {iv: string, ciphertext: string}

/**
 * Encrypt a category name using a collection of item labels. The resulting envelope
 * can be decrypted by supplying the same collection of labels in any order.
 */
export async function encryptCategoryName(name: string, items: string[])
{
	const payload = encoder.encode(name)
	const password = await deriveCategoryKey(items)

	// AES-GCM requires a unique, unpredictable initialization vector for each encryption
	const iv = crypto.getRandomValues(new Uint8Array(12))
	const config = {name: 'AES-GCM', iv}
	const ciphertext = await crypto.subtle.encrypt(config, password, payload)

	return {
		iv: toBase64(iv),
		ciphertext: toBase64(new Uint8Array(ciphertext)),
	}
}

/**
 * Attempt to decrypt a category name using a collection of item labels.
 */
export async function decryptCategoryName(envelope: SecretCategory, items: string[])
{
	try
	{
		const payload = fromBase64(envelope.ciphertext)
		const password = await deriveCategoryKey(items)

		const config = {name: 'AES-GCM', iv: fromBase64(envelope.iv)}
		const plaintext = await crypto.subtle.decrypt(config, password, payload)

		return new TextDecoder().decode(plaintext)
	}
	catch (ex)
	{
		// AES-GCM authentication fails when the key is incorrect
		// or the envelope has been corrupted
		return false
	}
}

/**
 * Derive a 256-bit encryption key from a collection of (unsorted) item labels.
 */
async function deriveCategoryKey(items: string[])
{
	const itemData = encoder.encode(JSON.stringify([...items]
		.map((label) => label.trim().toLowerCase())
		.sort((a, b) => (a < b) ? -1 : (a > b) ? 1 : 0)))

	// SHA-256 produces a deterministic digest of the sorted labels
	const digest = await crypto.subtle.digest('SHA-256', itemData)
	const material = await crypto.subtle.importKey('raw', digest, 'HKDF', false, ['deriveKey'])

	// HKDF then derives a key suitable for AES-GCM
	const keyConfig = {
		name: 'AES-GCM',
		length: 256,
	}
	const algorithm = {
		name: 'HKDF',
		hash: 'SHA-256',
		salt: new Uint8Array(32),
		info: encoder.encode('puzzle-category-v1'),
	}

	return crypto.subtle.deriveKey(algorithm, material, keyConfig, false, ['encrypt', 'decrypt'])
}
