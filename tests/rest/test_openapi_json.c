/* The document served at /openapi.json must be valid JSON, and every $ref in
 * it must name a schema that exists.
 */
#include <stdio.h>
#include <string.h>

#include <json-c/json.h>

const char *rest_api_openapi_json(void);

static int failures = 0;

static void check_refs(json_object *node, json_object *schemas)
{
	static const char prefix[] = "#/components/schemas/";

	if (json_object_is_type(node, json_type_array)) {
		for (size_t i = 0; i < (size_t)json_object_array_length(node); i++)
			check_refs(json_object_array_get_idx(node, i), schemas);
		return;
	}
	if (!json_object_is_type(node, json_type_object))
		return;

	json_object_object_foreach(node, key, val) {
		if (strcmp(key, "$ref") != 0) {
			check_refs(val, schemas);
			continue;
		}
		const char *ref = json_object_get_string(val);
		if (!ref || strncmp(ref, prefix, strlen(prefix)) != 0 ||
			!json_object_object_get_ex(schemas, ref + strlen(prefix), NULL)) {
			fprintf(stderr, "FAIL: unresolved $ref %s\n", ref ? ref : "(null)");
			failures++;
		}
	}
}

int main(void)
{
	enum json_tokener_error err = json_tokener_success;
	json_object *root = json_tokener_parse_verbose(rest_api_openapi_json(), &err);
	if (!root) {
		fprintf(stderr, "FAIL: /openapi.json is not valid JSON: %s\n", json_tokener_error_desc(err));
		return 1;
	}

	json_object *paths = NULL, *components = NULL, *schemas = NULL;
	if (!json_object_object_get_ex(root, "paths", &paths) ||
		!json_object_object_get_ex(root, "components", &components) ||
		!json_object_object_get_ex(components, "schemas", &schemas)) {
		fprintf(stderr, "FAIL: paths or components.schemas is missing\n");
		failures++;
	} else {
		check_refs(root, schemas);
	}

	json_object_put(root);
	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
