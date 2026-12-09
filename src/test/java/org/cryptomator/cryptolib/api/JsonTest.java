package org.cryptomator.cryptolib.api;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

class JsonTest {

	// {"s":"text","i":42,"f":42.0,"d":1.5,"big":4294967296,"t":true,"z":null,"a":[1,"two",[]],"o":{"x":1}}
	private static Json sample() {
		Map<String, Object> members = new LinkedHashMap<>();
		members.put("s", "text");
		members.put("i", 42);
		members.put("f", Json.Num.fromLiteral("42.0"));
		members.put("d", 1.5);
		members.put("big", 4294967296L);
		members.put("t", true);
		members.put("z", null);
		members.put("a", Arrays.asList(1, "two", Collections.emptyList()));
		members.put("o", Collections.singletonMap("x", 1));
		return Json.of(members);
	}

	@Test
	@DisplayName("every JSON type has its node type, navigation and conversion")
	void testAccess() {
		Json json = sample();
		Assertions.assertInstanceOf(Json.Obj.class, json);
		Assertions.assertEquals(Arrays.asList("s", "i", "f", "d", "big", "t", "z", "a", "o"), new ArrayList<>(json.asMap().keySet()), "members keep their order");
		Assertions.assertEquals("text", Assertions.assertInstanceOf(Json.Str.class, json.get("s")).asString());
		Assertions.assertEquals(42, Assertions.assertInstanceOf(Json.Num.class, json.get("i")).asInt());
		Assertions.assertEquals(42, json.get("f").asInt(), "an integer written with a fraction");
		Assertions.assertEquals(42L, json.get("f").asLong());
		Assertions.assertEquals(42.0, json.get("f").asDouble());
		Assertions.assertEquals(1.5, json.get("d").asDouble());
		Assertions.assertEquals(4294967296L, json.get("big").asLong());
		Assertions.assertTrue(Assertions.assertInstanceOf(Json.Bool.class, json.get("t")).asBoolean());
		Assertions.assertFalse(Json.of(false).asBoolean());
		Assertions.assertSame(Json.Null.INSTANCE, json.get("z"), "a null member is present");
		Json array = Assertions.assertInstanceOf(Json.Arr.class, json.get("a"));
		Assertions.assertEquals(3, array.asList().size());
		Assertions.assertEquals("two", array.get(1).asString());
		Assertions.assertEquals(1, json.get("o").get("x").asInt());
		Map<String, Json> members = json.asMap();
		Assertions.assertThrows(UnsupportedOperationException.class, members::clear);
		List<Json> values = array.asList();
		Assertions.assertThrows(UnsupportedOperationException.class, values::clear);
	}

	@Test
	@DisplayName("a value that is not what the caller asked for is rejected")
	void testMismatch() {
		Json json = sample();
		Json string = json.get("s");
		Json number = json.get("i");
		Json fraction = json.get("d");
		Json big = json.get("big");
		Json array = json.get("a");
		Json nil = json.get("z");
		Assertions.assertThrows(Json.ValueException.class, () -> json.get("missing"));
		Assertions.assertThrows(Json.ValueException.class, () -> json.get(0));
		Assertions.assertThrows(Json.ValueException.class, json::asList);
		Assertions.assertThrows(Json.ValueException.class, () -> string.get("x"));
		Assertions.assertThrows(Json.ValueException.class, () -> string.tryGet("x"));
		Assertions.assertThrows(Json.ValueException.class, string::asInt, "no coercion");
		Assertions.assertThrows(Json.ValueException.class, string::asBoolean);
		Assertions.assertThrows(Json.ValueException.class, number::asBoolean);
		Assertions.assertThrows(Json.ValueException.class, fraction::asInt);
		Assertions.assertThrows(Json.ValueException.class, fraction::asLong);
		Assertions.assertThrows(Json.ValueException.class, big::asInt);
		Assertions.assertThrows(Json.ValueException.class, array::asMap);
		Assertions.assertThrows(Json.ValueException.class, () -> array.get(3));
		Assertions.assertThrows(Json.ValueException.class, () -> array.get(-1));
		Assertions.assertThrows(Json.ValueException.class, nil::asString);
		Json.ValueException e = Assertions.assertThrows(Json.ValueException.class, number::asString);
		Assertions.assertEquals("JSON number is not a string", e.getMessage());
	}

	@Test
	@DisplayName("tryGet tells a missing member from a null member, tryValue treats them alike")
	void testMissingAndNull() {
		Json json = sample();
		Assertions.assertFalse(json.tryGet("missing").isPresent());
		Assertions.assertSame(Json.Null.INSTANCE, json.tryGet("z").orElse(null));
		Assertions.assertFalse(json.tryGet("z").flatMap(Json::tryValue).isPresent());
		Assertions.assertFalse(json.tryGet("missing").flatMap(Json::tryValue).isPresent());
		Assertions.assertEquals("text", json.tryGet("s").flatMap(Json::tryValue).map(Json::asString).orElse("default"));
	}

	@Test
	@DisplayName("numbers compare by value, keep their literal and convert exactly or not at all")
	void testNumbers() {
		Assertions.assertEquals(Json.of(1000), Json.Num.fromLiteral("1e3"));
		Assertions.assertEquals(Json.of(1000).hashCode(), Json.Num.fromLiteral("1.0E3").hashCode());
		Assertions.assertNotEquals(Json.of(1000), Json.of(1000.5));
		Assertions.assertNotEquals(Json.of(1), Json.of("1"));
		Assertions.assertEquals("-0.5e3", Json.Num.fromLiteral("-0.5e3").literal());
		Assertions.assertEquals(-500, Json.Num.fromLiteral("-0.5e3").asInt());
		Assertions.assertEquals(0.1, Json.Num.fromLiteral("0.1000000000000000055511151231257827").asDouble(), "rounded to the nearest double");
		Json huge = Json.Num.fromLiteral("1e999");
		Assertions.assertThrows(Json.ValueException.class, huge::asLong);
		Assertions.assertThrows(Json.ValueException.class, huge::asDouble, "not infinity");
	}

	@ParameterizedTest(name = "{0} is not a number literal")
	@ValueSource(strings = {"", "028", "abc", "1.", ".5", "+1", "NaN", "0x10", "1 "})
	void testInvalidNumberLiterals(String literal) {
		Assertions.assertThrows(IllegalArgumentException.class, () -> Json.Num.fromLiteral(literal));
	}

	@Test
	@DisplayName("toJava yields plain Java objects")
	void testToJava() {
		Map<String, Object> members = new LinkedHashMap<>();
		members.put("s", "text");
		members.put("i", 42);
		members.put("d", Json.Num.fromLiteral("1.0"));
		members.put("e", Json.Num.fromLiteral("1e3"));
		members.put("big", new BigInteger("12345678901234567890"));
		members.put("t", true);
		members.put("z", null);
		members.put("a", Arrays.asList(1, null));
		members.put("o", Collections.singletonMap("x", 1));
		Map<?, ?> map = Assertions.assertInstanceOf(Map.class, Json.of(members).toJava());
		Assertions.assertEquals("text", map.get("s"));
		Assertions.assertEquals(42L, map.get("i"));
		Assertions.assertEquals(1.0, map.get("d"), "written with a fraction");
		Assertions.assertEquals(1000.0, map.get("e"), "written with an exponent");
		Assertions.assertEquals(1.2345678901234567E19, map.get("big"), "integer beyond the range of long");
		Assertions.assertEquals(true, map.get("t"));
		Assertions.assertTrue(map.containsKey("z"));
		Assertions.assertNull(map.get("z"));
		Assertions.assertEquals(Arrays.asList(1L, null), map.get("a"));
		Assertions.assertEquals(Collections.singletonMap("x", 1L), map.get("o"));
		Assertions.assertThrows(UnsupportedOperationException.class, map::clear);
		Assertions.assertNull(Json.Null.INSTANCE.toJava());
	}

	@Test
	@DisplayName("of converts plain Java objects and is the inverse of toJava; toString is compact JSON")
	void testOf() {
		Map<String, Object> map = new LinkedHashMap<>();
		map.put("s", new StringBuilder("text"));
		map.put("i", 42);
		map.put("l", 42L);
		map.put("d", 1.5);
		map.put("bi", new BigInteger("12345678901234567890"));
		map.put("bd", new BigDecimal("1000").stripTrailingZeros());
		map.put("t", true);
		map.put("z", null);
		map.put("a", Arrays.asList(1, null, Collections.emptyList()));
		map.put("o", Collections.singletonMap("x", Json.of("y")));
		Json json = Json.of(map);
		Assertions.assertEquals("{\"s\":\"text\",\"i\":42,\"l\":42,\"d\":1.5,\"bi\":12345678901234567890,\"bd\":1E+3,\"t\":true,\"z\":null,\"a\":[1,null,[]],\"o\":{\"x\":\"y\"}}", json.toString());
		Assertions.assertSame(json, Json.of(json));
		Assertions.assertSame(Json.Null.INSTANCE, Json.of(null));
		Json sample = sample();
		Assertions.assertEquals(sample, Json.of(sample.toJava()));
		map.put("later", 1);
		Assertions.assertThrows(Json.ValueException.class, () -> json.get("later"), "a copy, not a view of the source map");
	}

	@Test
	@DisplayName("of rejects what JSON cannot represent")
	void testOfUnsupported() {
		Date date = new Date(0);
		Assertions.assertThrows(IllegalArgumentException.class, () -> Json.of(date));
		Assertions.assertThrows(IllegalArgumentException.class, () -> Json.of(Double.NaN));
		Assertions.assertThrows(IllegalArgumentException.class, () -> Json.of(Double.POSITIVE_INFINITY));
		Map<Integer, String> intKeys = Collections.singletonMap(1, "x");
		Assertions.assertThrows(IllegalArgumentException.class, () -> Json.of(intKeys));
		List<Object> nested = Collections.singletonList(date);
		Assertions.assertThrows(IllegalArgumentException.class, () -> Json.of(nested));
	}

	@Test
	@DisplayName("values are equal regardless of member order, but not of element order")
	void testEquals() {
		Map<String, Object> ab = new LinkedHashMap<>();
		ab.put("a", 1);
		ab.put("b", Arrays.asList(1, 2));
		Map<String, Object> ba = new LinkedHashMap<>();
		ba.put("b", Arrays.asList(1, 2));
		ba.put("a", 1);
		Assertions.assertEquals(Json.of(ab), Json.of(ba));
		Assertions.assertEquals(Json.of(ab).hashCode(), Json.of(ba).hashCode());
		Assertions.assertNotEquals(Json.of(Arrays.asList(1, 2)), Json.of(Arrays.asList(2, 1)));
		Assertions.assertNotEquals(Json.of(Collections.singletonMap("a", null)), Json.of(Collections.emptyMap()));
		Assertions.assertSame(Json.of(true), Json.of(true));
		Assertions.assertNotEquals(Json.of(true), Json.of(false));
		Assertions.assertNotEquals(Json.of("a"), Json.of("b"));
	}

}
