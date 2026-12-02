package org.cryptomator.cryptolib.uvf;

import org.cryptomator.cryptolib.api.Json;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

class VendorMapTest {

	private Map<String, Json> backing;
	private int changes;
	private VendorMap map;

	@BeforeEach
	void setup() {
		backing = new LinkedHashMap<>();
		backing.put("com.example.a", Json.of(1));
		backing.put("com.example.b", Json.of("two"));
		changes = 0;
		map = new VendorMap(backing, () -> changes++);
	}

	@ParameterizedTest(name = "{0} is a vendor-specific name")
	@ValueSource(strings = {"com.example", "org.cryptomator.hub.canonical", "a.b", "uvfx.y", "com.uvf.x"})
	void testVendorNames(String name) {
		Assertions.assertTrue(VendorMap.isVendorName(name));
	}

	@ParameterizedTest(name = "\"{0}\" is not a vendor-specific name")
	@ValueSource(strings = {"", "seeds", "enc", "uvf.spec.version", "uvf.x", ".", ".example", "com.", "com..example"})
	void testOtherNames(String name) {
		Assertions.assertFalse(VendorMap.isVendorName(name));
		Json value = Json.of(1);
		Assertions.assertThrows(IllegalArgumentException.class, () -> map.put(name, value));
		Assertions.assertEquals(0, changes);
	}

	@Test
	@DisplayName("reads reflect the backing map")
	void testRead() {
		Assertions.assertEquals(2, map.size());
		Assertions.assertEquals(Json.of(1), map.get("com.example.a"));
		Assertions.assertTrue(map.containsKey("com.example.b"));
		Assertions.assertNull(map.get("com.example.c"));
		Assertions.assertEquals(Arrays.asList("com.example.a", "com.example.b"), new ArrayList<>(map.keySet()));
		Assertions.assertEquals(backing, map);
		Assertions.assertEquals(0, changes);
	}

	@Test
	@DisplayName("put and remove write through and report actual changes only")
	void testPutAndRemove() {
		Assertions.assertNull(map.put("com.example.c", Json.of(true)));
		Assertions.assertEquals(Json.of(true), backing.get("com.example.c"));
		Assertions.assertEquals(1, changes);
		Assertions.assertEquals(Json.of(1), map.put("com.example.a", Json.Num.fromLiteral("1.0")), "an equal value");
		Assertions.assertEquals(1, changes);
		Assertions.assertEquals(Json.of(1), map.put("com.example.a", Json.of(2)));
		Assertions.assertEquals(2, changes);
		Assertions.assertNull(map.remove("com.example.absent"));
		Assertions.assertEquals(2, changes);
		Assertions.assertEquals(Json.of("two"), map.remove("com.example.b"));
		Assertions.assertFalse(backing.containsKey("com.example.b"));
		Assertions.assertEquals(3, changes);
		Assertions.assertThrows(NullPointerException.class, () -> map.put(null, Json.Null.INSTANCE));
		Assertions.assertNull(map.put("com.example.d", null), "null is stored as JSON null");
		Assertions.assertEquals(Json.Null.INSTANCE, backing.get("com.example.d"));
		Assertions.assertEquals(4, changes);
		Assertions.assertEquals(Json.Null.INSTANCE, map.put("com.example.d", Json.Null.INSTANCE), "an equal value");
		Assertions.assertEquals(4, changes);
	}

	@Test
	@DisplayName("putString, putNumber and putBoolean convert plain values")
	void testPutScalars() {
		Assertions.assertEquals(Json.of(1), map.putString("com.example.a", "one"));
		Assertions.assertEquals(Json.of("one"), map.putNumber("com.example.a", 2.5));
		Assertions.assertEquals(Json.of(2.5), map.putBoolean("com.example.a", true));
		Assertions.assertEquals(Json.of(true), map.putNumber("com.example.a", 7));
		Assertions.assertEquals(Json.of(7), backing.get("com.example.a"));
		Assertions.assertEquals(4, changes);
		Assertions.assertEquals(Json.of(7), map.putNumber("com.example.a", 7L), "an equal value");
		Assertions.assertEquals(4, changes);

		Assertions.assertThrows(NullPointerException.class, () -> map.putString("com.example.a", null));
		Assertions.assertThrows(NullPointerException.class, () -> map.putNumber("com.example.a", null));
		Assertions.assertThrows(IllegalArgumentException.class, () -> map.putNumber("com.example.a", Double.NaN));
		Assertions.assertThrows(IllegalArgumentException.class, () -> map.putString("invalid", "x"));
		Assertions.assertEquals(4, changes);
	}

	@Test
	@DisplayName("the inherited operations go through the same checks")
	void testInheritedOperations() {
		Map.Entry<String, Json> entry = map.entrySet().iterator().next();
		Assertions.assertEquals(Json.of(1), entry.setValue(Json.of(3)));
		Assertions.assertEquals(Json.of(3), backing.get("com.example.a"));
		Assertions.assertEquals(1, changes);
		entry.setValue(Json.of(3));
		Assertions.assertEquals(1, changes);
		Assertions.assertEquals(Json.of(3), entry.setValue(null));
		Assertions.assertEquals(Json.Null.INSTANCE, backing.get("com.example.a"));
		Assertions.assertEquals(2, changes);

		Iterator<String> names = map.keySet().iterator();
		names.next();
		names.remove();
		Assertions.assertFalse(backing.containsKey("com.example.a"));
		Assertions.assertEquals(3, changes);

		Map<String, Json> invalid = Collections.singletonMap("invalid", Json.of(1));
		Assertions.assertThrows(IllegalArgumentException.class, () -> map.putAll(invalid));
		map.putAll(Collections.singletonMap("com.example.c", Json.of(1)));
		map.computeIfAbsent("com.example.d", name -> Json.of(name));
		Assertions.assertEquals(Json.of("com.example.d"), backing.get("com.example.d"));
		Assertions.assertEquals(5, changes);
		map.clear();
		Assertions.assertTrue(backing.isEmpty());
		Assertions.assertEquals(8, changes);
	}

	@Test
	@DisplayName("a change can be vetoed")
	void testVeto() {
		VendorMap vetoing = new VendorMap(backing, () -> {
			throw new IllegalStateException("veto");
		});
		Json value = Json.of(2);
		Assertions.assertThrows(IllegalStateException.class, () -> vetoing.put("com.example.a", value));
		Assertions.assertThrows(IllegalStateException.class, () -> vetoing.remove("com.example.a"));
		Assertions.assertThrows(IllegalStateException.class, vetoing::clear);
		Assertions.assertEquals(Json.of(1), vetoing.put("com.example.a", Json.of(1)), "not a change");
		Assertions.assertEquals(2, backing.size());
	}

}
