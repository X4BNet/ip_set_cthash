"""Creation options shared by private-ipset regression and stress fixtures."""
from ipset_netlink import u32, HASHSIZE, MAXELEM


def create_options(kind, hashsize=8192, maximum=17):
    if kind not in ('hash:net24', 'cthash:ip,port'):
        raise ValueError('Unsupported private ipset type')
    value = u32(HASHSIZE, hashsize) + u32(MAXELEM, maximum)
    # cthash revision 5 does not register IPSET_ATTR_INITVAL.
    if kind == 'hash:net24':
        value += u32(17, 0)
    return value
