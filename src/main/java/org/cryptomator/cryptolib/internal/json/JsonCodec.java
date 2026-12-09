package org.cryptomator.cryptolib.internal.json;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.google.gson.stream.JsonWriter;
import com.google.gson.stream.MalformedJsonException;
import org.cryptomator.cryptolib.api.Json;
import org.jspecify.annotations.Nullable;

import java.io.EOFException;
import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads and writes {@link Json} values as JSON text.
 * <p>
 * This is the only class that knows the JSON library (Gson's streaming API), so that the library can be exchanged here. It builds and inspects values through the public API of
 * {@link Json} only.
 */
public final class JsonCodec {

	private JsonCodec() {
	}

	/**
	 * Parses a JSON document leniently, i.e. accepting common deviations from the JSON grammar such as comments or single-quoted strings.
	 *
	 * @param json The document
	 * @return The document's value; {@link Json.Null#INSTANCE} if the document is empty
	 * @throws SyntaxException If the document is malformed
	 */
	public static Json parse(String json) throws SyntaxException {
		try {
			return parse(new StringReader(json));
		} catch (IOException e) {
			throw new UncheckedIOException(e); // a StringReader does not fail
		}
	}

	/**
	 * Parses a JSON document leniently, see {@link #parse(String)}.
	 *
	 * @param reader Source of the document; not closed by this method
	 * @return The document's value; {@link Json.Null#INSTANCE} if the document is empty
	 * @throws IOException If reading fails
	 * @throws SyntaxException If the document is malformed
	 */
	// same behaviour as Gson's JsonParser: lenient, an empty document is null, nothing may follow the value
	public static Json parse(Reader reader) throws IOException, SyntaxException {
		JsonReader in = new JsonReader(reader);
		in.setStrictness(Strictness.LENIENT);
		boolean empty = true;
		try {
			in.peek();
			empty = false;
			Json result = readValue(in);
			if (in.peek() != JsonToken.END_DOCUMENT) {
				throw new SyntaxException("Did not consume the entire document", null);
			}
			return result;
		} catch (EOFException e) {
			if (empty) {
				return Json.Null.INSTANCE;
			}
			throw new SyntaxException("Incomplete JSON", e);
		} catch (MalformedJsonException | IllegalStateException | IllegalArgumentException e) {
			throw new SyntaxException("Malformed JSON", e);
		}
	}

	private static Json readValue(JsonReader in) throws IOException {
		switch (in.peek()) {
			case BEGIN_OBJECT:
				return readObject(in);
			case BEGIN_ARRAY:
				return readArray(in);
			case STRING:
				return Json.of(in.nextString());
			case NUMBER:
				return Json.Num.fromLiteral(in.nextString()); // the literal as written
			case BOOLEAN:
				return Json.of(in.nextBoolean());
			case NULL:
				in.nextNull();
				return Json.Null.INSTANCE;
			default:
				throw new MalformedJsonException("Unexpected token " + in.peek());
		}
	}

	private static Json readObject(JsonReader in) throws IOException {
		Map<String, Json> members = new LinkedHashMap<>();
		in.beginObject();
		while (in.hasNext()) {
			members.put(in.nextName(), readValue(in)); // a repeated name keeps its position and takes the last value
		}
		in.endObject();
		return Json.of(members);
	}

	private static Json readArray(JsonReader in) throws IOException {
		List<Json> values = new ArrayList<>();
		in.beginArray();
		while (in.hasNext()) {
			values.add(readValue(in));
		}
		in.endArray();
		return Json.of(values);
	}

	/**
	 * @param json A value
	 * @return The value as compact JSON text
	 */
	public static String serialize(Json json) {
		StringWriter writer = new StringWriter();
		try {
			write(json, writer, false);
		} catch (IOException e) {
			throw new UncheckedIOException(e); // a StringWriter does not fail
		}
		return writer.toString();
	}

	/**
	 * Writes a value as JSON text.
	 *
	 * @param json The value
	 * @param writer Destination; flushed but not closed by this method
	 * @param pretty Whether to indent members and elements on separate lines
	 * @throws IOException If writing fails
	 */
	public static void write(Json json, Writer writer, boolean pretty) throws IOException {
		JsonWriter out = new JsonWriter(writer);
		out.setStrictness(Strictness.LENIENT);
		out.setHtmlSafe(false); // base64 padding stays "=" instead of being escaped
		out.setSerializeNulls(true);
		if (pretty) {
			out.setIndent("  ");
		}
		writeValue(json, out);
		out.flush();
	}

	private static void writeValue(Json json, JsonWriter out) throws IOException {
		if (json instanceof Json.Obj) {
			out.beginObject();
			for (Map.Entry<String, Json> member : json.asMap().entrySet()) {
				out.name(member.getKey());
				writeValue(member.getValue(), out);
			}
			out.endObject();
		} else if (json instanceof Json.Arr) {
			out.beginArray();
			for (Json value : json.asList()) {
				writeValue(value, out);
			}
			out.endArray();
		} else if (json instanceof Json.Str) {
			out.value(json.asString());
		} else if (json instanceof Json.Num) {
			out.jsonValue(((Json.Num) json).literal());
		} else if (json instanceof Json.Bool) {
			out.value(json.asBoolean());
		} else {
			out.nullValue();
		}
	}

	/**
	 * Thrown when a document is not JSON, not even leniently.
	 */
	public static final class SyntaxException extends Exception {

		private SyntaxException(String message, @Nullable Throwable cause) {
			super(message, cause);
		}

	}

}
