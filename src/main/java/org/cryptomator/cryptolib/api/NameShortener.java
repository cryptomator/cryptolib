package org.cryptomator.cryptolib.api;

import org.cryptomator.cryptolib.cvf8.Cvf8NameShortener;
import org.cryptomator.cryptolib.uvf.UvfNameShortener;
import org.jspecify.annotations.Nullable;

import java.util.regex.Pattern;

/**
 * Maps names that are too long for the underlying storage to short names and back.
 * <p>
 * Shortening is independent of name encryption: it involves no keys, performs no I/O and treats names as opaque strings. A long name is stored under a name derived from its hash, and a
 * sidecar file holds the full name. On the way back the sidecar's contents are verified against that hash. Reading and writing sidecars, caching and the order of file operations are up
 * to the caller. All paths are relative to the directory containing the entry and use {@code /} as separator.
 * <p>
 * Instances are immutable and thread-safe. {@link UnlockedVault#nameShortener()} returns the one matching a vault's configuration.
 *
 * <h2>Unified Vault Format: listing a directory</h2>
 * A sync service may leave conflicting copies such as {@code <hash>.shortened (1).uvf} behind, and may store a name as is that became too long by such a suffix. {@link #isShortened(String)}
 * and {@link #isSidecar(String)} recognize regular names only, so an application has to repair these entries while listing a directory, unless shortening is {@link #DISABLED}:
 * <ol>
 *     <li>Hide every entry matching {@link #UVF_SIDECAR_NAME}.</li>
 *     <li>For an entry matching {@link #UVF_SHORTENED_NAME}, read and {@link #unshorten(String, byte[]) verify} the sidecar of its hash and insert the entry's suffix, if any, before the
 *     last extension of the original name.</li>
 *     <li>If the resulting name is not {@link #shorten(String) stored} under the name the entry was found at, write the sidecar of the resulting name, then move the entry without
 *     replacing an existing one. The previous sidecar is kept.</li>
 *     <li>Report the resulting name only if all of this succeeded, so that every reported long name has its {@code <hash>.shortened.uvf} and {@code <hash>.original.uvf}. Otherwise the
 *     entry is rejected, i.e. not reported.</li>
 * </ol>
 * {@snippet lang="java" :
 * for (String entryName : entryNames) { // the names found in the directory dir, collected before any of them is moved
 * 	if (NameShortener.UVF_SIDECAR_NAME.matcher(entryName).matches()) {
 * 		continue; // sidecars and their conflicting copies are hidden
 * 	}
 * 	try {
 * 		String name = entryName;
 * 		Matcher m = NameShortener.UVF_SHORTENED_NAME.matcher(entryName);
 * 		if (m.matches()) {
 * 			String shortenedName = m.group("hash") + ".shortened.uvf";
 * 			byte[] sidecar = Files.readAllBytes(dir.resolve(shortener.sidecarFile(shortenedName)));
 * 			String original = shortener.unshorten(shortenedName, sidecar); // verifies that the sidecar belongs to this hash
 * 			int extension = original.lastIndexOf('.') < 0 ? original.length() : original.lastIndexOf('.');
 * 			name = original.substring(0, extension) + m.group("suffix") + original.substring(extension); // the suffix is empty unless this is a conflicting copy
 * 		}
 * 		ShortenedVaultNode shortened = shortener.shorten(name); // null if the name is not long
 * 		if (shortened != null && !shortened.shortenedName().equals(entryName)) { // a conflicting copy, or a long name stored as is
 * 			Files.write(dir.resolve(shortened.sidecarFile()), shortened.sidecarContents()); // sidecar first
 * 			Files.move(dir.resolve(entryName), dir.resolve(shortened.shortenedName())); // fails if the target exists
 * 		}
 * 		names.add(name);
 * 	} catch (IOException | AuthenticationFailedException | IllegalArgumentException e) {
 * 		// rejected: sidecar missing or not matching, reserved name, or the entry could not be repaired
 * 	}
 * }
 * }
 */
public interface NameShortener {

	/**
	 * The smallest threshold that enables shortening for the Unified Vault Format: the length of a shortened name.
	 */
	int MIN_UVF_THRESHOLD = 46;

	/**
	 * Matches the name of a shortened entry of the Unified Vault Format, including conflicting copies of it: group {@code hash} is the hash of the full name, group {@code suffix} what e.g.
	 * a sync service inserted ({@code " (1)"} in {@code <hash>.shortened (1).uvf}), which is empty for a regular shortened name.
	 */
	Pattern UVF_SHORTENED_NAME = Pattern.compile("(?<hash>[A-Z2-7]{32})\\.shortened(?<suffix>.*)\\.uvf");

	/**
	 * Matches the name of a sidecar file of the Unified Vault Format, including conflicting copies of it, with the same groups as {@link #UVF_SHORTENED_NAME}.
	 */
	Pattern UVF_SIDECAR_NAME = Pattern.compile("(?<hash>[A-Z2-7]{32})\\.original(?<suffix>.*)\\.uvf");

	/**
	 * The threshold denoting that names are not shortened.
	 */
	int DISABLED = -1;

	/**
	 * Creates the shortener of Cryptomator Vault Format 8: a long name is stored as directory {@code <hash>.c9s} containing {@code name.c9s}.
	 *
	 * @param threshold Names with more characters than this are shortened; Cryptomator uses 220
	 * @return The shortener
	 */
	static NameShortener cvf8(int threshold) {
		return new Cvf8NameShortener(threshold);
	}

	/**
	 * Creates the shortener of the Unified Vault Format: a long name is stored as {@code <hash>.shortened.uvf} next to {@code <hash>.original.uvf}.
	 *
	 * @param threshold Names with more UTF-8 bytes than this are shortened; {@link #DISABLED} or at least {@link #MIN_UVF_THRESHOLD}, 220 is recommended
	 * @return The shortener
	 * @throws IllegalArgumentException If the threshold is invalid
	 */
	static NameShortener uvf(int threshold) {
		return new UvfNameShortener(threshold);
	}

	/**
	 * @return The threshold above which names are shortened, or {@link #DISABLED}
	 */
	int threshold();

	/**
	 * Computes how a name is stored if it exceeds the threshold.
	 *
	 * @param name A name as produced by the layer above, usually {@link VaultNode#name()}
	 * @return The shortened node, or {@code null} if the name does not exceed the threshold and is stored as is
	 * @throws IllegalArgumentException If the name is not long but reserved, i.e. it would be mistaken for a shortened name or a sidecar
	 */
	@Nullable ShortenedVaultNode shorten(String name);

	/**
	 * @param entryName The name of an entry found in a directory
	 * @return {@code true} if the entry is stored under a regular shortened name, whose full name is held by {@link #sidecarFile(String)}; {@code false} for a conflicting copy
	 */
	boolean isShortened(String entryName);

	/**
	 * @param entryName The name of an entry found in a directory
	 * @return {@code true} if the entry is a sidecar file and must be hidden from the layer above; {@code false} for a conflicting copy, and never the case for Cryptomator Vault Format
	 * 8, which stores sidecars inside the entry
	 */
	boolean isSidecar(String entryName);

	/**
	 * @param shortenedName The name of a shortened entry
	 * @return Path of the sidecar file holding the entry's full name
	 * @throws IllegalArgumentException If {@code shortenedName} is not a {@link #isShortened(String) shortened name}
	 */
	String sidecarFile(String shortenedName);

	/**
	 * Restores the full name of a shortened entry from its sidecar, verifying that the sidecar belongs to the entry.
	 *
	 * @param shortenedName The name of a shortened entry
	 * @param sidecarContents The contents of the file at {@link #sidecarFile(String)}
	 * @return The full name
	 * @throws IllegalArgumentException If {@code shortenedName} is not a {@link #isShortened(String) shortened name}
	 * @throws AuthenticationFailedException If the contents are not valid UTF-8 or do not hash to {@code shortenedName}, or (Unified Vault Format) do not exceed the threshold
	 */
	String unshorten(String shortenedName, byte[] sidecarContents) throws AuthenticationFailedException;

}
