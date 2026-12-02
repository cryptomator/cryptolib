package org.cryptomator.cryptolib.uvf;

import org.cryptomator.cryptolib.api.Json;
import org.cryptomator.cryptolib.api.UvfVendorMap;
import org.jspecify.annotations.Nullable;

import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * A live, mutable view of the vendor-specific entries of {@code vault.uvf}'s payload or protected header.
 * <p>
 * It accepts only {@link #isVendorName(String) vendor-specific names}, stores a {@code null} value as {@link Json.Null#INSTANCE}, and reports every actual change before applying it.
 */
final class VendorMap extends AbstractMap<String, Json> implements UvfVendorMap {

	private static final String RESERVED_PREFIX = "uvf."; // names defined by the specification

	private final Map<String, Json> entries;
	private final Runnable beforeChange;
	private final Set<Map.Entry<String, Json>> entrySet = new EntrySet();

	/**
	 * @param entries The backing map, containing only vendor-specific names; it must not be modified other than through this view
	 * @param beforeChange Called before every modification that changes the map's contents; may throw to veto it
	 */
	VendorMap(Map<String, Json> entries, Runnable beforeChange) {
		this.entries = entries;
		this.beforeChange = beforeChange;
	}

	/**
	 * @param name A payload member or header parameter name
	 * @return Whether the name is in reverse domain name notation (at least two non-empty labels separated by dots, e.g. {@code com.example.field}) and not reserved for the specification
	 */
	static boolean isVendorName(String name) {
		if (name.startsWith(RESERVED_PREFIX)) {
			return false;
		}
		int labels = 0;
		int labelStart = 0;
		for (int i = 0; i <= name.length(); i++) {
			if (i == name.length() || name.charAt(i) == '.') {
				if (i == labelStart) {
					return false; // empty label
				}
				labels++;
				labelStart = i + 1;
			}
		}
		return labels >= 2;
	}

	@Override
	public @Nullable Json put(String name, @Nullable Json value) {
		Objects.requireNonNull(name, "name");
		if (!isVendorName(name)) {
			throw new IllegalArgumentException("Not a vendor-specific name in reverse domain name notation: " + name);
		}
		Json newValue = nullToJsonNull(value);
		Json previous = entries.get(name);
		if (!newValue.equals(previous)) {
			beforeChange.run();
			entries.put(name, newValue);
		}
		return previous;
	}

	// the backing map never holds null: a null value means JSON's null, an absent entry is removed
	private static Json nullToJsonNull(@Nullable Json value) {
		return value == null ? Json.Null.INSTANCE : value;
	}

	@Override
	public @Nullable Json get(@Nullable Object name) {
		return entries.get(name);
	}

	@Override
	public boolean containsKey(@Nullable Object name) {
		return entries.containsKey(name);
	}

	@Override
	public @Nullable Json remove(@Nullable Object name) {
		if (!entries.containsKey(name)) {
			return null;
		}
		beforeChange.run();
		return entries.remove(name);
	}

	@Override
	public Set<Map.Entry<String, Json>> entrySet() {
		return entrySet;
	}

	// AbstractMap and AbstractSet implement every other operation (clear, keySet, values, removeIf, …) on top of this iterator
	private final class EntrySet extends AbstractSet<Map.Entry<String, Json>> {

		@Override
		public int size() {
			return entries.size();
		}

		@Override
		public Iterator<Map.Entry<String, Json>> iterator() {
			Iterator<Map.Entry<String, Json>> delegate = entries.entrySet().iterator();
			return new Iterator<Map.Entry<String, Json>>() {

				@Override
				public boolean hasNext() {
					return delegate.hasNext();
				}

				@Override
				public Map.Entry<String, Json> next() {
					return new Entry(delegate.next());
				}

				@Override
				public void remove() {
					beforeChange.run();
					delegate.remove();
				}

			};
		}

	}

	// writes through to the backing entry, with the same checks as put
	private final class Entry implements Map.Entry<String, Json> {

		private final Map.Entry<String, Json> delegate;

		private Entry(Map.Entry<String, Json> delegate) {
			this.delegate = delegate;
		}

		@Override
		public String getKey() {
			return delegate.getKey();
		}

		@Override
		public Json getValue() {
			return delegate.getValue();
		}

		@Override
		public Json setValue(@Nullable Json value) {
			Json newValue = nullToJsonNull(value);
			Json previous = delegate.getValue();
			if (!newValue.equals(previous)) {
				beforeChange.run();
				delegate.setValue(newValue);
			}
			return previous;
		}

		@Override
		public boolean equals(@Nullable Object obj) {
			return delegate.equals(obj);
		}

		@Override
		public int hashCode() {
			return delegate.hashCode();
		}

		@Override
		public String toString() {
			return delegate.toString();
		}

	}

}
