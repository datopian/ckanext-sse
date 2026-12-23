import json
import logging

import ckan.authz
import ckan.plugins as plugins
import ckan.plugins.toolkit as toolkit
import logging
from ckanext.sse import action, auth
from ckanext.sse import cli, upload_security, upload_scan, session_policy, token_scope
from ckanext.sse import password_policy, login_throttle, account_lifecycle, file_history
from ckanext.sse import scim, mail_suppression, dashboards, data_access, reset_key, search_values
import ckan.authz
from ckanext.sse.blueprints import dataset, request_access_dashboard, admin, data_reuse
from .model import (
    PackageAccessRequest, PackageAccessRequestEvent, FormResponse,
    UserPasswordHistory, Dashboard, DashboardPreview, DashboardRedirect,
    DashboardGroup,
)
import ckanext.sse.activity as activity
from ckanext.sse.helpers import (
    is_org_admin_by_package_id,
    is_admin_of_any_org,
    get_data_reuse_field_labels,
)
from ckan import logic, model, plugins
from .utils import update_resource_extra
import ckanext.sse.signals as signals
from ckanext.sse import action
from ckanext.sse.validators import (
    coverage_json_object,
    ib1_dataset_assurance_validator,
    ib1_sensitivity_class_validator,
    ib1_trust_framework_validator,
    resource_type_validator,
    schema_json_object,
    schema_output_string_json,
)

log = logging.getLogger(__name__)

class SsePlugin(plugins.SingletonPlugin):
    plugins.implements(plugins.IConfigurer)
    plugins.implements(plugins.IValidators)
    plugins.implements(plugins.ITemplateHelpers)
    plugins.implements(plugins.IActions)
    plugins.implements(plugins.IAuthFunctions)
    plugins.implements(plugins.IPackageController, inherit=True)
    plugins.implements(plugins.IConfigurable, inherit=True)
    plugins.implements(plugins.IBlueprint)
    plugins.implements(plugins.ISignal, inherit=True)
    plugins.implements(plugins.IPermissionLabels)
    plugins.implements(plugins.IResourceController, inherit=True)
    plugins.implements(plugins.IClick)
    plugins.implements(plugins.IApiToken, inherit=True)

    # IPermissionLabels
    def get_dataset_labels(self, dataset_obj: model.Package) -> list[str]:
        if dataset_obj.state == "active" and not dataset_obj.private:
            return ["public"]
        if ckan.authz.check_config_permission("allow_dataset_collaborators"):
            # Add a generic label for all this dataset collaborators
            labels = ["collaborator-%s" % dataset_obj.id]
        else:
            labels = []

        groups = dataset_obj.get_groups("user_group")

        for group in groups:
            labels.append("user-group-%s" % group.id)

        if dataset_obj.owner_org:
            labels.append("member-%s" % dataset_obj.owner_org)
        else:
            labels.append("creator-%s" % dataset_obj.creator_user_id)

        return labels

    # IConfigurable
    def configure(self, config_):
        data_access.log_approved_organisations()
        from ckan.model import meta
        if not PackageAccessRequest.__table__.exists(meta.engine):
            PackageAccessRequest.__table__.create(meta.engine)
        PackageAccessRequest.add_missing_columns(meta.engine)
        if not PackageAccessRequestEvent.__table__.exists(meta.engine):
            PackageAccessRequestEvent.__table__.create(meta.engine)
            # Requests made before history was kept get their current state.
            PackageAccessRequestEvent.backfill()
        if not FormResponse.__table__.exists(meta.engine):
            FormResponse.__table__.create(meta.engine)
        if not UserPasswordHistory.__table__.exists(meta.engine):
            UserPasswordHistory.__table__.create(meta.engine)
        Dashboard.__table__.create(meta.engine, checkfirst=True)
        DashboardPreview.__table__.create(meta.engine, checkfirst=True)
        DashboardRedirect.__table__.create(meta.engine, checkfirst=True)
        DashboardGroup.__table__.create(meta.engine, checkfirst=True)
        # No-op unless ckanext.sse.mail_suppressed_users lists accounts.
        mail_suppression.install()
        # Gives password reset and invite links a lifetime (CKAN 2.10 has none).
        reset_key.install()

    # ITemplateHelpers
    def get_helpers(self):
        return {
                    'is_org_admin_by_package_id': is_org_admin_by_package_id,
        'is_admin_of_any_org': is_admin_of_any_org,
        'get_data_reuse_field_labels': get_data_reuse_field_labels,
        'sse_password_policy_rules': password_policy.policy_rules,
        'sse_resource_file_history': file_history.resource_file_history,
        'sse_reset_key_ttl_minutes': reset_key.ttl_minutes,
        }

    # IPermissionLabels
    def get_user_dataset_labels(self, user_obj: model.User) -> list[str]:
        labels = ["public"]
        if not user_obj or user_obj.is_anonymous:
            return labels
        user_groups = toolkit.get_action("group_list_authz")(
            {
                "user": user_obj.name,
                "for_view": True,
                "auth_user_obj": user_obj,
                "use_cache": False,
            }
        )

        filtered_groups = [
            group for group in user_groups if group["type"] == "user_group"
        ]

        labels.append("creator-%s" % user_obj.id)

        orgs = logic.get_action("organization_list_for_user")(
            {"user": user_obj.id}, {"permission": "read"}
        )
        labels.extend("member-%s" % o["id"] for o in orgs)
        labels.extend("user-group-%s" % o["id"] for o in filtered_groups)

        if ckan.authz.check_config_permission("allow_dataset_collaborators"):
            # Add a label for each dataset this user is a collaborator of
            datasets = logic.get_action("package_collaborator_list_for_user")(
                {"ignore_auth": True}, {"id": user_obj.id}
            )

            labels.extend("collaborator-%s" % d["package_id"] for d in datasets)

        return labels

    # IBlueprint
    def get_blueprint(self):
        return [
            dataset.blueprint,
            *request_access_dashboard.get_blueprints(),
            admin.blueprint,
            data_reuse.blueprint,
            # SCIM 2.0 endpoint for Entra user-deactivation sync (AC-2.13).
            scim.blueprint,
            # Routeless: AC-7 login lockout. Runs first of the before-request
            # handlers because it only inspects the anonymous login-form
            # submission and has to reject a locked login before the view
            # checks the credentials at all.
            login_throttle.blueprint,
            # Routeless: enforces the AC-12 idle/absolute session caps before
            # every view. Runs before the password check so a timed-out user
            # is sent to login rather than to a form it is about to sign them
            # out of.
            session_policy.blueprint,
            # Routeless: blocks a user with an expired password until they set
            # a new one (IA-5 rotation).
            password_policy.blueprint,
            # Least-privilege scoping for named API tokens; only acts on
            # requests carrying a scoped token.
            token_scope.blueprint,
            # Routeless: refuses file downloads the caller may not read.
            data_access.blueprint,
            # Routeless: re-disables an inactivity-disabled account that SSO
            # silently reactivated, and shows a disabled user why on CKAN's
            # login (AC-2.3).
            account_lifecycle.blueprint,
        ]

    # IConfigurer
    def update_config(self, config_):
        toolkit.add_template_directory(config_, "templates")
        toolkit.add_public_directory(config_, "public")
        toolkit.add_resource("assets", "sse")

    # IPackageController
    def create(self, entity):
        if entity.type == "showcase":
            return entity

        if entity.owner_org:
            org_name = toolkit.get_action("organization_show")(
                {"ignore_auth": True}, {"id": entity.owner_org}
            )["name"]
            entity.url = "{0}/@{1}/{2}".format(
                toolkit.config.get("ckanext.dcat.base_uri", "").rstrip("/"),
                org_name,
                entity.name,
            )
        else:
            entity.url = "{0}/dataset/{1}".format(
                toolkit.config.get("ckanext.dcat.base_uri", "").rstrip("/"),
                entity.name,
            )
        return entity

    # IPackageController
    def edit(self, entity):
        if entity.type == "showcase":
            return entity

        if entity.owner_org:
            org_name = toolkit.get_action("organization_show")(
                {"ignore_auth": True}, {"id": entity.owner_org}
            )["name"]
            entity.url = "{0}/@{1}/{2}".format(
                toolkit.config.get("ckanext.dcat.base_uri", "").rstrip("/"),
                org_name,
                entity.name,
            )
        else:
            entity.url = "{0}/dataset/{1}".format(
                toolkit.config.get("ckanext.dcat.base_uri", "").rstrip("/"),
                entity.name,
            )
        return entity

    # IPackageController
    def before_dataset_search(self, data_dict):
        data_dict["qf"] = "text_ngram"
        return data_dict


    def before_dataset_index(self, data_dict):
        if data_dict.get("coverage", False):
            data_dict["coverage"] = json.dumps(data_dict["coverage"])
        if data_dict.get("format"):
            data_dict["format"] = json.dumps(data_dict["format"])

        dataset = json.loads(data_dict.get("data_dict"))
        resources = dataset.get("resources", [])
        has_geospatial_data = False
        has_geospatial_datastore_active = False
        has_datastore_active = False
        for resource in resources:
            is_geospatial = resource.get("is_geospatial", False)
            datastore_active = resource.get("datastore_active", False)
            
            if not has_datastore_active and datastore_active:
                has_datastore_active = True

            if is_geospatial:
                if not has_geospatial_data:
                    has_geospatial_data = True

                if datastore_active and not has_geospatial_datastore_active:
                    has_geospatial_datastore_active = True

        data_dict["has_geospatial_data"] = has_geospatial_data
        data_dict["has_geospatial_datastore_active"] = has_geospatial_datastore_active
        data_dict["has_datastore_active"] = has_datastore_active

        return data_dict

    # IValidators
    def get_validators(self):
        return {
            "coverage_json_object": coverage_json_object,
            "schema_json_object": schema_json_object,
            "resource_type_validator": resource_type_validator,
            "schema_output_string_json": schema_output_string_json,
            "ib1_trust_framework_validator": ib1_trust_framework_validator,
            "ib1_sensitivity_class_validator": ib1_sensitivity_class_validator,
            "ib1_dataset_assurance_validator": ib1_dataset_assurance_validator,
            # Shadows CKAN's own validator of the same name, which is how the
            # password policy reaches every schema that sets a password.
            "user_password_validator": password_policy.user_password_validator,
        }

    # IActions
    def get_actions(self):
        actions = {
            "package_create": action.package_create,
            "resource_activity_list": action.resource_activity_list,
            "resource_activity_page": action.resource_activity_page,
            "package_collaborator_create": action.package_collaborator_create,
            "package_collaborator_delete": action.package_collaborator_delete,
            "request_access_to_dataset": action.request_access_to_dataset,
            "my_access_requests": action.my_access_requests,
            "my_data_reuse_submissions": action.my_data_reuse_submissions,
            "package_update": action.package_update,
            "package_show": action.package_show,
            "user_login": action.user_login,
            "reactivation_request": action.reactivation_request,
            "package_search": action.package_search,
            "daily_report_activity": activity.dashboard_activity_list_for_all_users,
            "search_package_list": action.search_package_list,
            "user_extras": action.user_extras,
            "smart_meter_token_create": action.smart_meter_token_create,
            "data_api_token_create": action.data_api_token_create,
            "data_reuse_create": action.data_reuse_create,
            "data_reuse_list": action.data_reuse_list,
            "data_reuse_show": action.data_reuse_show,
            "data_reuse_update": action.data_reuse_update,
            "data_reuse_patch": action.data_reuse_patch,
            "data_reuse_delete": action.data_reuse_delete,
            "resources_stats": action.resources_stats,
            # Chained: they only record when a password changed, so the
            # rotation window has something to measure from.
            "user_create": password_policy.user_create,
            "user_update": password_policy.user_update,
        }
        actions.update(dashboards.get_actions())

        # Chaining onto a missing action raises at startup, and datastore
        # withholds this one unless sqlsearch is enabled.
        if toolkit.asbool(
            toolkit.config.get("ckan.datastore.sqlsearch.enabled", False)
        ):
            actions["datastore_search_sql"] = action.datastore_search_sql

        return actions

    # IAuthFunctions
    def get_auth_functions(self):
        return {
            "my_access_requests": auth.my_access_requests,
            "my_data_reuse_submissions": auth.my_data_reuse_submissions,
            "data_reuse_create": auth.data_reuse_create,
            "data_reuse_list": auth.data_reuse_list,
            "data_reuse_show": auth.data_reuse_show,
            "data_reuse_update": auth.data_reuse_update,
            "data_reuse_delete": auth.data_reuse_delete,
            "datastore_search": data_access.datastore_search,
            "datastore_search_sql": data_access.datastore_search_sql,
            "user_update": reset_key.user_update,
            **dashboards.get_auth_functions(),
        }

    # ISignal
    def get_signal_subscriptions(self):
        subscriptions = {}
        for source in (signals.get_subscriptions(),
                       login_throttle.get_subscriptions(),
                       session_policy.get_subscriptions()):
            for signal, receivers in source.items():
                # Merged rather than combined with ``update``, so two modules
                # subscribing to the same signal keep both receivers.
                subscriptions.setdefault(signal, []).extend(receivers)
        return subscriptions

    # IResourceController
    def before_resource_create(self, context, resource):
        # SI-7: allowlist + checksum before the file reaches storage.
        upload_security.before_create(context, resource)
        upload_scan.before_change(context, resource)

    def before_resource_update(self, context, current, resource):
        upload_security.before_update(context, current, resource)
        upload_scan.before_change(context, resource)

    def after_resource_create(self, context, data_dict):
        upload_scan.after_change(context, data_dict)
        upload_security.after_change(context, data_dict)
        resource_id = data_dict.get("id")
        resource_format = data_dict.get("format") or ""
        if resource_format.lower() == "geojson":
            update_resource_extra(resource_id, "is_geospatial", "True")
        return data_dict

    def after_resource_update(self, context, data_dict):
        upload_scan.after_change(context, data_dict)
        upload_security.after_change(context, data_dict)
        resource = model.Resource.get(data_dict.get("id"))
        if resource is not None:
            search_values.resource_changed(
                resource.id, resource.state == "active" and dashboards.eligible_package(resource.package))
        return data_dict

    def before_resource_delete(self, context, resource, resources):
        search_values.resource_removed(resource.get("id"))

    # IPackageController
    def after_dataset_update(self, context, pkg_dict):
        # Made private or restricted: dashboard search filters stop keeping its values.
        package = model.Package.get(pkg_dict.get("id"))
        if package is not None and not dashboards.eligible_package(package):
            for resource in package.resources:
                search_values.resource_removed(resource.id)

    def after_dataset_delete(self, context, pkg_dict):
        package = model.Package.get(pkg_dict.get("id"))
        if package is not None:
            for resource in package.resources:
                search_values.resource_removed(resource.id)

    # IClick
    def get_commands(self):
        return cli.get_commands()

    # IApiToken
    def postprocess_api_token(self, data, jti, data_dict):
        # Give only the frontend token a hard expiry; other token names are
        # returned untouched.
        return token_scope.set_token_expiry(data, jti, data_dict)
