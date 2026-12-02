package org.cryptomator.cryptolib.internal.json;

import org.cryptomator.cryptolib.api.Json;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

class JsonCodecTest {

	@Test
	@DisplayName("every JSON type is parsed into its node type")
	void testParse() throws JsonCodec.SyntaxException {
		Json parsed = JsonCodec.parse("{\"s\":\"text\",\"n\":42,\"t\":true,\"f\":false,\"z\":null,\"a\":[1,\"two\",[]],\"o\":{\"x\":{}}}");
		Map<String, Object> expected = new LinkedHashMap<>();
		expected.put("s", "text");
		expected.put("n", 42);
		expected.put("t", true);
		expected.put("f", false);
		expected.put("z", null);
		expected.put("a", Arrays.asList(1, "two", Collections.emptyList()));
		expected.put("o", Collections.singletonMap("x", Collections.emptyMap()));
		Assertions.assertEquals(Json.of(expected), parsed);
		Assertions.assertEquals(new ArrayList<>(expected.keySet()), new ArrayList<>(parsed.asMap().keySet()), "members keep their order");
	}

	@Test
	@DisplayName("top-level values, an empty document and repeated member names")
	void testParseSpecialDocuments() throws JsonCodec.SyntaxException {
		Assertions.assertEquals(Json.of("text"), JsonCodec.parse("\"text\""));
		Assertions.assertEquals(Json.of(1), JsonCodec.parse(" 1 "));
		Assertions.assertSame(Json.Null.INSTANCE, JsonCodec.parse("null"));
		Assertions.assertSame(Json.Null.INSTANCE, JsonCodec.parse(""), "as Gson's JsonParser");
		Assertions.assertEquals(JsonCodec.parse("{\"a\":2,\"b\":1}"), JsonCodec.parse("{\"a\":1,\"b\":1,\"a\":2}"), "the last value wins");
	}

	@Test
	@DisplayName("parsing is lenient")
	void testParseLenient() throws JsonCodec.SyntaxException {
		Json expected = JsonCodec.parse("{\"a\":\"b\",\"c\":[1,2]}");
		Assertions.assertEquals(expected, JsonCodec.parse("{'a':'b', c:[1,2]} // comment"));
		Assertions.assertEquals(expected, JsonCodec.parse("/* comment */ {a:'b';c=[1;2]}"));
	}

	@ParameterizedTest(name = "{0} is malformed")
	@ValueSource(strings = {"{", "{\"a\":}", "[1,2", "\"unterminated", "{\"a\":1} trailing", "{\"a\":1}{\"b\":2}", "[1e99999999999]"})
	void testParseMalformed(String json) {
		Assertions.assertThrows(JsonCodec.SyntaxException.class, () -> JsonCodec.parse(json));
	}

	@ParameterizedTest(name = "{0} is written back unchanged")
	@ValueSource(strings = {"0", "-0", "42", "1.0", "1.50", "1e3", "1E+3", "-2.5e-7", "12345678901234567890", "0.1000000000000000055511151231257827"})
	void testNumberLiterals(String literal) throws JsonCodec.SyntaxException {
		Json.Num num = Assertions.assertInstanceOf(Json.Num.class, JsonCodec.parse(literal));
		Assertions.assertEquals(literal, num.literal());
		Assertions.assertEquals("[" + literal + "]", JsonCodec.serialize(JsonCodec.parse("[" + literal + "]")));
	}

	@ParameterizedTest(name = "{0} is serialized compactly and without HTML escaping")
	@ValueSource(strings = {"\"a=b<c>&'\\\"\\\\\\n\\u0000\"", "[]", "{}", "{\"b\":1,\"a\":[true,false,null]}"})
	void testSerialize(String json) throws JsonCodec.SyntaxException {
		Json parsed = JsonCodec.parse(json);
		Assertions.assertEquals(json, JsonCodec.serialize(parsed));
		Assertions.assertEquals(json, parsed.toString());
	}

	@Test
	@DisplayName("pretty output puts members and elements on separate lines, indented by two spaces")
	void testWritePretty() throws IOException, JsonCodec.SyntaxException {
		Json json = JsonCodec.parse("{\"a\":\"Zm9v\",\"b\":[1,2],\"c\":{}}");
		StringWriter writer = new StringWriter();
		JsonCodec.write(json, writer, true);
		Assertions.assertEquals("{\n  \"a\": \"Zm9v\",\n  \"b\": [\n    1,\n    2\n  ],\n  \"c\": {}\n}", writer.toString());
		Assertions.assertEquals(json, JsonCodec.parse(writer.toString()));
	}

}
