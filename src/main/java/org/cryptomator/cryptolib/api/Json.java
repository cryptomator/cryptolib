package org.cryptomator.cryptolib.api;

import org.cryptomator.cryptolib.internal.json.JsonCodec;
import org.jspecify.annotations.Nullable;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * An immutable JSON value: exactly one of {@link Null}, {@link Bool}, {@link Num}, {@link Str}, {@link Arr} or {@link Obj}.
 * <p>
 * Values are created with {@link #of(Object)}. They are read by navigating ({@link #get(String)}, {@link #get(int)}) and converting ({@link #asString()}, {@link #asInt()}, …), which
 * throws a {@link ValueException} if a value is not what the caller expects, or by testing for the type with {@code instanceof}. Two values are equal if they denote the same JSON value:
 * numbers compare numerically, objects regardless of the order of their members.
 *
 * @implNote The hierarchy is closed (private constructor, final nested subclasses) and can be declared {@code sealed} once the language level allows it. The nested names deliberately
 * avoid {@code String}, {@code Number}, {@code Boolean} and {@code Object}, which would shadow the {@code java.lang} types inside this class. Method names follow the JDK's JSON API
 * (JEP 540) where the concepts match.
 */
public abstract class Json {

	private Json() {
	}

	/**
	 * Converts a plain Java object, the inverse of {@link #toJava()}.
	 *
	 * @param value {@code null}, a {@code Json}, {@code CharSequence}, {@code Boolean}, {@code Number}, {@code Map} with string keys or {@code Iterable}; the latter two containing such values
	 * @return The JSON value
	 * @throws IllegalArgumentException If the value or a nested value is of another type or a non-finite number
	 */
	public static Json of(@Nullable Object value) {
		if (value == null) {
			return Null.INSTANCE;
		} else if (value instanceof Json) {
			return (Json) value;
		} else if (value instanceof CharSequence) {
			return new Str(value.toString());
		} else if (value instanceof Boolean) {
			return Bool.valueOf((Boolean) value);
		} else if (value instanceof Number) {
			return new Num(value.toString());
		} else if (value instanceof Map) {
			return Obj.fromJava((Map<?, ?>) value);
		} else if (value instanceof Iterable) {
			return Arr.fromJava((Iterable<?>) value);
		} else {
			throw new IllegalArgumentException("Not representable in JSON: " + value.getClass().getName());
		}
	}

	/**
	 * Converts this value to plain Java objects, the inverse of {@link #of(Object)}.
	 *
	 * @return {@code null}, a {@code String}, {@code Boolean}, {@code Long} or {@code Double} (see {@link Num#toJava()}), unmodifiable {@code List} or unmodifiable {@code Map}
	 */
	public abstract @Nullable Object toJava();

	/**
	 * @param name A member name
	 * @return The member's value, which may be {@link Null#INSTANCE}
	 * @throws ValueException If this is not an object or has no such member
	 */
	public Json get(String name) {
		throw mismatch("an object");
	}

	/**
	 * @param name A member name
	 * @return The member's value, which may be {@link Null#INSTANCE}; empty if there is no such member
	 * @throws ValueException If this is not an object
	 */
	public Optional<Json> tryGet(String name) {
		throw mismatch("an object");
	}

	/**
	 * @param index An element's position
	 * @return The element
	 * @throws ValueException If this is not an array or the index is out of bounds
	 */
	public Json get(int index) {
		throw mismatch("an array");
	}

	/**
	 * @return This value, or empty if it is {@link Null#INSTANCE}; {@code object.tryGet(name).flatMap(Json::tryValue)} thus treats a missing and a null member alike
	 */
	public Optional<Json> tryValue() {
		return Optional.of(this);
	}

	/**
	 * @return The string
	 * @throws ValueException If this is not a string
	 */
	public String asString() {
		throw mismatch("a string");
	}

	/**
	 * @return The number, if it is an integer within the range of {@code int}; it may be written with a fraction or exponent, e.g. {@code 42.0}
	 * @throws ValueException If this is not a number, or the number has a fractional part or is out of range
	 */
	public int asInt() {
		throw mismatch("a number");
	}

	/**
	 * @return The number, if it is an integer within the range of {@code long}; it may be written with a fraction or exponent, e.g. {@code 42.0}
	 * @throws ValueException If this is not a number, or the number has a fractional part or is out of range
	 */
	public long asLong() {
		throw mismatch("a number");
	}

	/**
	 * @return The number, rounded to the nearest {@code double}
	 * @throws ValueException If this is not a number or its magnitude exceeds the range of {@code double}
	 */
	public double asDouble() {
		throw mismatch("a number");
	}

	/**
	 * @return The boolean
	 * @throws ValueException If this is not a boolean
	 */
	public boolean asBoolean() {
		throw mismatch("a boolean");
	}

	/**
	 * @return The object's members in their order (unmodifiable)
	 * @throws ValueException If this is not an object
	 */
	public Map<String, Json> asMap() {
		throw mismatch("an object");
	}

	/**
	 * @return The array's elements (unmodifiable)
	 * @throws ValueException If this is not an array
	 */
	public List<Json> asList() {
		throw mismatch("an array");
	}

	// "null", "boolean", "number", "string", "array" or "object", for messages
	abstract String kind();

	private ValueException mismatch(String expected) {
		return new ValueException("JSON " + kind() + " is not " + expected);
	}

	/**
	 * @return This value as compact JSON text
	 */
	@Override
	public String toString() {
		return JsonCodec.serialize(this);
	}

	/**
	 * Thrown when a value is not what the caller asked for: it is of another type, a member or element does not exist, or a number does not fit the requested type.
	 */
	public static final class ValueException extends RuntimeException {

		private ValueException(String message) {
			super(message);
		}

		private ValueException(String message, Throwable cause) {
			super(message, cause);
		}

	}

	/**
	 * The JSON literal {@code null}.
	 */
	public static final class Null extends Json {

		// lives here and not in Json: a superclass initializer creating a subclass instance can deadlock class loading
		public static final Null INSTANCE = new Null();

		private Null() {
		}

		@Override
		public Optional<Json> tryValue() {
			return Optional.empty();
		}

		@Override
		public @Nullable Object toJava() {
			return null;
		}

		@Override
		String kind() {
			return "null";
		}

	}

	/**
	 * One of the JSON literals {@code true} and {@code false}.
	 */
	public static final class Bool extends Json {

		private static final Bool TRUE = new Bool(true);
		private static final Bool FALSE = new Bool(false);

		private final boolean value;

		private Bool(boolean value) {
			this.value = value;
		}

		// not named "of": that would overload the inherited Json.of(Object), which wins for a boxed argument
		private static Bool valueOf(boolean value) {
			return value ? TRUE : FALSE;
		}

		@Override
		public boolean asBoolean() {
			return value;
		}

		@Override
		public Boolean toJava() {
			return value;
		}

		@Override
		String kind() {
			return "boolean";
		}

	}

	/**
	 * A JSON number. It keeps the literal it was created from, so that writing it back does not alter its notation or precision.
	 */
	public static final class Num extends Json {

		private static final Pattern JSON_NUMBER = Pattern.compile("-?(?:0|[1-9]\\d*)(?:\\.\\d+)?(?:[eE][+-]?\\d+)?");

		private final String literal;
		private final BigDecimal value;

		private Num(String literal) {
			if (!JSON_NUMBER.matcher(literal).matches()) {
				throw new IllegalArgumentException("Not a JSON number: " + literal);
			}
			this.literal = literal;
			this.value = new BigDecimal(literal);
		}

		/**
		 * Creates a number from JSON text, e.g. to retain more digits than a {@code double} holds.
		 *
		 * @param literal The number as written in JSON text, e.g. {@code -0.5e3}
		 * @return The number
		 * @throws IllegalArgumentException If the literal is not a number according to the JSON grammar
		 */
		// not named "of": that would overload the inherited Json.of(Object)
		public static Num fromLiteral(String literal) {
			return new Num(literal);
		}

		/**
		 * @return The number as written in JSON text
		 */
		public String literal() {
			return literal;
		}

		@Override
		public int asInt() {
			try {
				return value.intValueExact();
			} catch (ArithmeticException e) {
				throw new ValueException(literal + " cannot be represented as an int", e);
			}
		}

		@Override
		public long asLong() {
			try {
				return value.longValueExact();
			} catch (ArithmeticException e) {
				throw new ValueException(literal + " cannot be represented as a long", e);
			}
		}

		@Override
		public double asDouble() {
			double result = value.doubleValue();
			if (Double.isInfinite(result)) {
				throw new ValueException(literal + " cannot be represented as a double");
			}
			return result;
		}

		/**
		 * @return A {@code Long} if the number is written without fraction and exponent and fits; a {@code Double} otherwise
		 */
		@Override
		public Number toJava() {
			if (literal.indexOf('.') == -1 && literal.indexOf('e') == -1 && literal.indexOf('E') == -1) {
				try {
					return value.longValueExact();
				} catch (ArithmeticException e) {
					return value.doubleValue();
				}
			}
			return value.doubleValue();
		}

		@Override
		String kind() {
			return "number";
		}

		@Override
		public boolean equals(@Nullable Object obj) {
			return obj instanceof Num && value.compareTo(((Num) obj).value) == 0; // numerically equal, regardless of notation
		}

		@Override
		public int hashCode() {
			return value.stripTrailingZeros().hashCode();
		}

	}

	/**
	 * A JSON string.
	 */
	public static final class Str extends Json {

		private final String value;

		private Str(String value) {
			this.value = value;
		}

		@Override
		public String asString() {
			return value;
		}

		@Override
		public String toJava() {
			return value;
		}

		@Override
		String kind() {
			return "string";
		}

		@Override
		public boolean equals(@Nullable Object obj) {
			return obj instanceof Str && value.equals(((Str) obj).value);
		}

		@Override
		public int hashCode() {
			return value.hashCode();
		}

	}

	/**
	 * A JSON array.
	 */
	public static final class Arr extends Json {

		private final List<Json> values;

		private Arr(List<Json> values) {
			this.values = Collections.unmodifiableList(values);
		}

		private static Arr fromJava(Iterable<?> javaValues) {
			List<Json> values = new ArrayList<>();
			for (Object javaValue : javaValues) {
				values.add(Json.of(javaValue));
			}
			return new Arr(values);
		}

		@Override
		public Json get(int index) {
			if (index < 0 || index >= values.size()) {
				throw new ValueException("Index " + index + " out of bounds for JSON array of length " + values.size());
			}
			return values.get(index);
		}

		@Override
		public List<Json> asList() {
			return values;
		}

		@Override
		public List<@Nullable Object> toJava() {
			List<@Nullable Object> result = new ArrayList<>(values.size());
			for (Json value : values) {
				result.add(value.toJava());
			}
			return Collections.unmodifiableList(result);
		}

		@Override
		String kind() {
			return "array";
		}

		@Override
		public boolean equals(@Nullable Object obj) {
			return obj instanceof Arr && values.equals(((Arr) obj).values);
		}

		@Override
		public int hashCode() {
			return values.hashCode();
		}

	}

	/**
	 * A JSON object. Members keep their order; two objects are equal regardless of it.
	 */
	public static final class Obj extends Json {

		private final Map<String, Json> members;

		private Obj(Map<String, Json> members) {
			this.members = Collections.unmodifiableMap(members);
		}

		private static Obj fromJava(Map<?, ?> javaMembers) {
			Map<String, Json> members = new LinkedHashMap<>();
			for (Map.Entry<?, ?> javaMember : javaMembers.entrySet()) {
				if (!(javaMember.getKey() instanceof String)) {
					throw new IllegalArgumentException("Not a JSON member name: " + javaMember.getKey());
				}
				members.put((String) javaMember.getKey(), Json.of(javaMember.getValue()));
			}
			return new Obj(members);
		}

		@Override
		public Json get(String name) {
			Json value = members.get(name);
			if (value == null) {
				throw new ValueException("JSON object has no member \"" + name + "\"");
			}
			return value;
		}

		@Override
		public Optional<Json> tryGet(String name) {
			return Optional.ofNullable(members.get(name));
		}

		@Override
		public Map<String, Json> asMap() {
			return members;
		}

		@Override
		public Map<String, @Nullable Object> toJava() {
			Map<String, @Nullable Object> result = new LinkedHashMap<>();
			for (Map.Entry<String, Json> member : members.entrySet()) {
				result.put(member.getKey(), member.getValue().toJava());
			}
			return Collections.unmodifiableMap(result);
		}

		@Override
		String kind() {
			return "object";
		}

		@Override
		public boolean equals(@Nullable Object obj) {
			return obj instanceof Obj && members.equals(((Obj) obj).members);
		}

		@Override
		public int hashCode() {
			return members.hashCode();
		}

	}

}
