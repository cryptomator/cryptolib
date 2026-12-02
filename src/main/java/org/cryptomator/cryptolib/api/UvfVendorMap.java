package org.cryptomator.cryptolib.api;

import org.jspecify.annotations.Nullable;

import java.util.Map;
import java.util.Objects;

/**
 * The vendor-specific entries of {@code vault.uvf}'s encrypted payload or protected header by name, as a live view of an {@link UvfUnlockedVault}: changes take effect once
 * {@link UvfUnlockedVault#serializeConfig()} is written back.
 * <p>
 * Names must be in reverse domain name notation (at least two non-empty labels separated by dots, such as {@code com.example.myfield}) and must not start with {@code uvf.}. Every operation
 * that adds or replaces an entry rejects other names with an {@link IllegalArgumentException}. Once the vault is destroyed, modifications throw an {@link IllegalStateException}.
 */
public interface UvfVendorMap extends Map<String, Json> {

	/**
	 * Sets an entry to a JSON value of any kind, e.g. an object or array created by {@link Json#of(Object)}.
	 *
	 * @param name The entry's name
	 * @param value The new value; {@code null} is stored as JSON's {@code null} ({@link Json.Null#INSTANCE}), use {@link #remove(Object)} to delete an entry
	 * @return The previous value, {@code null} if there was none
	 * @throws IllegalArgumentException If the name is not vendor-specific
	 */
	@Override
	@Nullable Json put(String name, @Nullable Json value);

	/**
	 * Sets an entry to a JSON string.
	 *
	 * @param name The entry's name
	 * @param value The new value
	 * @return The previous value, {@code null} if there was none
	 * @throws IllegalArgumentException If the name is not vendor-specific
	 */
	default @Nullable Json putString(String name, CharSequence value) {
		return put(name, Json.of(Objects.requireNonNull(value, "value")));
	}

	/**
	 * Sets an entry to a JSON number.
	 *
	 * @param name The entry's name
	 * @param value The new value
	 * @return The previous value, {@code null} if there was none
	 * @throws IllegalArgumentException If the name is not vendor-specific or the value is not finite
	 */
	default @Nullable Json putNumber(String name, Number value) {
		return put(name, Json.of(Objects.requireNonNull(value, "value")));
	}

	/**
	 * Sets an entry to a JSON boolean.
	 *
	 * @param name The entry's name
	 * @param value The new value
	 * @return The previous value, {@code null} if there was none
	 * @throws IllegalArgumentException If the name is not vendor-specific
	 */
	default @Nullable Json putBoolean(String name, boolean value) {
		return put(name, Json.of(value));
	}

}
