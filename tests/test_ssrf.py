import main


def test_private_and_metadata_addresses_are_blocked():
    for ip in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "::ffff:10.0.0.1"]:
        assert main.is_blocked_ip(ip)


def test_public_address_is_allowed():
    assert not main.is_blocked_ip("93.184.216.34")