import json
from unittest.mock import Mock, patch

import pytest

from tplinkrouterc6u import TplinkRouterSG
from tplinkrouterc6u.common.exception import ClientException, ClientError


@pytest.fixture
def router():
    return TplinkRouterSG('http://router.invalid', 'unused')


@pytest.mark.parametrize('method', ['get_mesh_nodes', 'get_mesh_clients'])
@pytest.mark.parametrize('failure', [TimeoutError(), ClientError('errorcode timeout')])
def test_mesh_retry_on_same_session(router, method, failure):
    router.request = Mock(side_effect=[failure, []])
    with pytest.raises(type(failure)):
        getattr(router, method)()
    assert getattr(router, method)() == []
    assert [c.args[0] for c in router.request.call_args_list] == [router._url_easymesh_device_list] * 2


def test_mesh_detail_timeout_is_not_an_empty_snapshot(router):
    router.request = Mock(side_effect=[[{'mac': '02-00-00-00-00-01'}], TimeoutError()])
    with pytest.raises(TimeoutError):
        router.get_mesh_clients()


def test_explicit_sg_unsupported_response_cached(router):
    router._logged = True
    router._stok = router._sysauth = 'mock'
    payload = {'success': False, 'errorcode': 'no such callback'}
    with patch.object(router, '_aes_encrypt', return_value='body'), \
         patch.object(router, '_build_request_signature', return_value='signature'), \
         patch.object(router, '_aes_decrypt', return_value=json.dumps(payload)), \
         patch('tplinkrouterc6u.client.sg.post') as post:
        post.return_value.json.return_value = {'data': 'encrypted'}
        assert router.get_mesh_nodes() == []
        assert router.get_mesh_clients() == []
        assert post.call_count == 2


def test_concurrent_blacklist_removal_cannot_report_success(router):
    target = {'mac': '02-00-00-00-00-01', 'name': 'target'}
    other = {'mac': '02-00-00-00-00-02', 'name': 'other'}
    router.request = Mock(side_effect=[[target, other], {}, []])
    with pytest.raises(ClientException, match='Unexpected blacklist change'):
        router.unblock_device(target['mac'])
    assert router.request.call_count == 3


@pytest.mark.parametrize('flag,mode', [(None, 'black'), ('off', None), ('unknown', 'white'), ('on', 'other')])
def test_access_status_must_be_complete(router, flag, mode):
    router.request = Mock(side_effect=[{'enable': flag}, {'access_mode': mode}])
    with pytest.raises(ClientError):
        router.get_access_control()


@pytest.mark.parametrize('forms', [
    [{}, [], []],
    [{'enable': 'off'}, [{'key': 'a', 'type': 'openvpn'}], []],
    [{'enable': 'off'}, [], [{'mac': '02-00-00-00-00-01'}]],
    [{'enable': 'off'}, [], None],
])
def test_incomplete_vpn_status(router, forms):
    router.request = Mock(side_effect=forms)
    with pytest.raises(ClientError):
        router.get_vpn_client_status()
