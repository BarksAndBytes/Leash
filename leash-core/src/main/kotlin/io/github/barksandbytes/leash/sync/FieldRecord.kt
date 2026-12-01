package io.github.barksandbytes.leash.sync

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import java.util.TreeMap

/**
 * Record bodies for per-field merging ([RecordType.perField]): each field carries the clock of the
 * change that last set it, so edits to different fields on different devices both survive, and for
 * the same field the later edit wins. Deleting a record always wins over edits.
 *
 * Body JSON: `{"leash.fields":1,"f":{field: value},"s":{field: [wallMillis, counter, node]}}`, keys
 * sorted, so the same content always encodes to the same text.
 */
object FieldRecord {
    const val MAX_FIELDS = 1_000
    const val MAX_FIELD_NAME = 128
    private const val FORMAT_KEY = "leash.fields"
    private val json = Json

    data class Parsed(val fields: Map<String, JsonElement>, val stamps: Map<String, Hlc>)

    /** The record's field values, for the app to read. */
    fun values(body: String): JsonObject = JsonObject(parse(body).fields)

    /** The clock of the change that last set each field. */
    fun stamps(body: String): Map<String, Hlc> = parse(body).stamps

    fun parse(body: String): Parsed {
        val root = json.parseToJsonElement(body).jsonObject
        require(root[FORMAT_KEY]?.jsonPrimitive?.int == 1) { "Not a per-field record" }
        val f = root["f"]?.jsonObject ?: throw IllegalArgumentException("Missing fields")
        val s = root["s"]?.jsonObject ?: throw IllegalArgumentException("Missing stamps")
        require(f.keys == s.keys) { "Every field needs a stamp" }
        require(f.size <= MAX_FIELDS) { "Too many fields" }
        val stamps = s.mapValues { (k, v) ->
            require(k.length in 1..MAX_FIELD_NAME) { "Bad field name" }
            val a = v.jsonArray
            require(a.size == 3) { "Bad stamp" }
            Hlc(a[0].jsonPrimitive.long, a[1].jsonPrimitive.long, a[2].jsonPrimitive.content)
        }
        return Parsed(f, stamps)
    }

    /** True if [body] is a well-formed per-field record whose stamps are no later than [notAfter]. */
    fun isValid(body: String, notAfter: Hlc): Boolean = runCatching {
        parse(body).stamps.values.all { it <= notAfter }
    }.getOrDefault(false)

    fun encode(fields: Map<String, JsonElement>, stamps: Map<String, Hlc>): String {
        require(fields.keys == stamps.keys) { "Every field needs a stamp" }
        val f = TreeMap(fields)
        val s = TreeMap(stamps.mapValues { (_, h) -> JsonArray(listOf(JsonPrimitive(h.wallMillis), JsonPrimitive(h.counter), JsonPrimitive(h.node))) })
        return json.encodeToString(JsonObject.serializer(), JsonObject(linkedMapOf(FORMAT_KEY to JsonPrimitive(1), "f" to JsonObject(f), "s" to JsonObject(s))))
    }

    /** [current] (null for a new record) with [changes] applied, each stamped [stamp]. */
    fun update(current: String?, changes: Map<String, JsonElement>, stamp: Hlc): String {
        require(changes.keys.all { it.length in 1..MAX_FIELD_NAME }) { "Field names are 1-$MAX_FIELD_NAME characters" }
        val p = current?.let(::parse) ?: Parsed(emptyMap(), emptyMap())
        return encode(p.fields + changes, p.stamps + changes.mapValues { stamp })
    }

    /**
     * Combines two versions of a record (null = deleted). Deleted wins; otherwise each field takes the
     * value with the later stamp. Order doesn't matter and joining twice changes nothing, so devices
     * that merge independently end up with the same text.
     */
    fun join(a: String?, b: String?): String? {
        if (a == null || b == null) return null
        if (a == b) return a
        val pa = parse(a)
        val pb = parse(b)
        val fields = HashMap<String, JsonElement>()
        val stamps = HashMap<String, Hlc>()
        for (k in pa.fields.keys + pb.fields.keys) {
            val sa = pa.stamps[k]
            val sb = pb.stamps[k]
            val takeB = when {
                sa == null -> true
                sb == null -> false
                sb > sa -> true
                sb < sa -> false
                // Same stamp (only from a buggy or hostile device): pick one the same way everywhere.
                else -> pb.fields.getValue(k).toString() > pa.fields.getValue(k).toString()
            }
            if (takeB) { fields[k] = pb.fields.getValue(k); stamps[k] = sb!! } else { fields[k] = pa.fields.getValue(k); stamps[k] = sa!! }
        }
        return encode(fields, stamps)
    }
}
