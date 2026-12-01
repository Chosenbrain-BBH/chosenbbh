"""Fixed-host managed public peers with shared verified HTTPS and live expiry checks."""
from .hackerone_transport import HackerOneReader, DiscoveryTransportFailed


class ManagedHackerOneReader(HackerOneReader):
    def __init__(self, *, peer_profile=None, checkpoint, **options):
        if not callable(checkpoint):
            raise ValueError('HackerOne checkpoint required')
        self._peer_profile = peer_profile
        self._expected_peer = None
        def check():
            checkpoint()
            if peer_profile is not None:
                from .financial_peers import load_financial_peers
                addresses = load_financial_peers(peer_profile)
                if self._expected_peer is not None and self._expected_peer not in addresses:
                    raise DiscoveryTransportFailed('HackerOne peer approval changed')
        super().__init__(checkpoint=check, **options)

    def _resolve_addresses(self, host, live):
        if self._peer_profile is None:
            return super()._resolve_addresses(host, live)
        if host != 'api.hackerone.com':
            raise DiscoveryTransportFailed('HackerOne peer host differs')
        from .financial_peers import load_financial_peers
        live()
        return load_financial_peers(self._peer_profile)

    def _select_address(self, addresses):
        address = super()._select_address(addresses)
        self._expected_peer = str(address) if self._peer_profile is not None else None
        return address

