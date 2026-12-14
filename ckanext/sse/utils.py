import json
import logging
from sqlalchemy import bindparam
from sqlalchemy.sql.expression import func
from sqlalchemy.sql.functions import coalesce
from sqlalchemy.dialects.postgresql import TEXT, JSONB
import ckan.model as model
import ckan.lib.search as search
import ckan.plugins.toolkit as tk

log = logging.getLogger(__name__)


def update_resource_extra(resource_id, field, value):
    resource = model.Resource.get(resource_id)
    assert resource
    model.Session.query(model.Resource).filter(
        model.Resource.id == resource_id
    ).update(
        {
            'extras': func.jsonb_set(
                coalesce(
                    model.resource_table.c.extras,
                    '{}',
                ).cast(JSONB),
                '{' + field + '}',
                json.dumps(value),
            ).cast(TEXT)
        },
        synchronize_session='fetch',
    )
    model.Session.commit()
    model.Session.expire(resource, ['extras'])

    context = {
        'model': model,
        'ignore_auth': True,
        'validate': False,
        'use_cache': False
    }

    psi = search.PackageSearchIndex()
    _data_dict = tk.get_action('package_show')(context, {
        'id': resource.package_id
    })
    for resource in _data_dict['resources']:
        if resource['id'] == resource_id:
            resource[field] = value
            psi.index_package(_data_dict)
            break


def update_resource_extras(resource_id, fields, only_if=None):
    """Write several resource extras in one transaction.

    The row is locked first. If ``only_if(row)`` is given and returns False,
    nothing is written and False is returned: a save that replaced the file
    either waits for this write or has already made the check fail.
    """
    row = (model.Session.query(model.Resource)
           .filter(model.Resource.id == resource_id)
           .with_for_update()
           .populate_existing()
           .one_or_none())
    if row is None or (only_if is not None and not only_if(row)):
        model.Session.rollback()
        return False
    model.Session.query(model.Resource).filter(
        model.Resource.id == resource_id
    ).update(
        {
            'extras': coalesce(model.resource_table.c.extras, '{}').cast(JSONB)
            .op('||')(bindparam('fields', fields, type_=JSONB)).cast(TEXT)
        },
        synchronize_session='fetch',
    )
    model.Session.commit()
    model.Session.expire(row, ['extras'])

    # The write is committed: a failed reindex must not stop the caller's
    # cleanup. The index catches up on the dataset's next save.
    try:
        context = {'model': model, 'ignore_auth': True, 'validate': False, 'use_cache': False}
        search.PackageSearchIndex().index_package(
            tk.get_action('package_show')(context, {'id': row.package_id}))
    except Exception:
        log.exception('Could not reindex dataset %s', row.package_id)
    return True
