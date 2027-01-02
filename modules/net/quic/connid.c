// SPDX-License-Identifier: GPL-2.0-or-later
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Connection ID management.
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#include <crypto/algapi.h>
#include <linux/quic.h>
#include <net/sock.h>

#include "common.h"
#include "connid.h"

/* Look up a source connection ID (SCID) in the global source connection ID hash
 * table. Must be called with RCU read-side protection held. On success, returns
 * the connection ID with a reference held on its socket.
 */
struct quic_conn_id *quic_conn_id_lookup(struct net *net, u8 *scid, u32 len)
{
	struct quic_shash_head *head = quic_source_conn_id_head(net, scid, len);
	struct quic_source_conn_id *s_conn_id;
	struct quic_conn_id *conn_id = NULL;
	struct hlist_nulls_node *node;

	WARN_ON_ONCE(!rcu_read_lock_held());

	hlist_nulls_for_each_entry_rcu(s_conn_id, node, &head->head, node) {
		if (net != sock_net(s_conn_id->sk))
			continue;
		if (s_conn_id->common.id.len != len ||
		    memcmp(scid, &s_conn_id->common.id.data, len))
			continue;
		if (likely(refcount_inc_not_zero(&s_conn_id->sk->sk_refcnt)))
			conn_id = &s_conn_id->common.id;
		break;
	}
	/* No need to check get_nulls_value(node) != hash for !conn_id, as
	 * hashtable size is fixed and a conn_id can not rehashed.
	 */
	return conn_id;
}

static bool quic_conn_id_token_match(struct quic_dest_conn_id *dcid,
				     const u8 *token)
{
	return !dcid->common.dead &&
	       memchr_inv(dcid->token, 0, QUIC_CONN_ID_TOKEN_LEN) &&
	       !crypto_memneq(dcid->token, token, QUIC_CONN_ID_TOKEN_LEN);
}

/* Check if a given stateless reset token exists in the used connection IDs
 * on path 0 and any additional paths. Skips all-zero tokens.
 */
bool quic_conn_id_token_exists(struct quic_conn_id_set *id_set, u8 *token)
{
	struct quic_common_conn_id *common, *last_used;
	struct quic_dest_conn_id *dcid;

	/* Determine the furthest used CID by sequence number. */
	last_used = id_set->active;
	if (id_set->alt && id_set->alt->number > last_used->number)
		last_used = id_set->alt;

	/* Fast path: check the furthest used CID first. */
	dcid = (struct quic_dest_conn_id *)last_used;
	if (quic_conn_id_token_match(dcid, token))
		return true;

	/* Switching the active CID does not retire the previous one. */
	list_for_each_entry(common, &id_set->head, list) {
		if (common == last_used) {
			if (!id_set->path_active)
				break;
			continue;
		}
		if (common->path_id ? !common->used :
		    common->number > last_used->number)
			continue;
		dcid = (struct quic_dest_conn_id *)common;
		if (quic_conn_id_token_match(dcid, token))
			return true;
	}
	return false;
}

static void quic_source_conn_id_free_rcu(struct rcu_head *head)
{
	struct quic_source_conn_id *s_conn_id;

	s_conn_id = container_of(head, struct quic_source_conn_id, rcu);
	kfree(s_conn_id);
}

static void quic_source_conn_id_free(struct quic_source_conn_id *s_conn_id)
{
	u8 *data = s_conn_id->common.id.data;
	u32 len = s_conn_id->common.id.len;
	struct quic_shash_head *head;

	head = quic_source_conn_id_head(sock_net(s_conn_id->sk), data, len);
	spin_lock_bh(&head->lock);
	hlist_nulls_del_init_rcu(&s_conn_id->node);
	spin_unlock_bh(&head->lock);

	/* Freeing is deferred via RCU to avoid use-after-free during
	 * concurrent lookups.
	 */
	call_rcu(&s_conn_id->rcu, quic_source_conn_id_free_rcu);
}

static void quic_conn_id_del(struct quic_common_conn_id *common)
{
	list_del(&common->list);
	if (!common->hashed) {
		kfree(common);
		return;
	}
	quic_source_conn_id_free((struct quic_source_conn_id *)common);
}

/* Count live CIDs up to the first gap in this path's ordered list. */
static void quic_conn_id_update_count(struct quic_conn_id_set *id_set,
				      u8 path_id)
{
	struct quic_common_conn_id *common;
	u32 next = U32_MAX;
	u8 count = 0;

	list_for_each_entry(common, &id_set->head, list) {
		if (common->path_id < path_id)
			continue;
		if (common->path_id != path_id)
			break;
		if (next != U32_MAX && common->number != next &&
		    !id_set->source)
			break;
		if (!common->dead && count < U8_MAX)
			count++;
		next = common->number + 1;
	}
	id_set->use_count[path_id] = count;
}

/* Add a connection ID with sequence number and associated private data to the
 * connection ID set.  A source connection ID added with NULL data is not
 * inserted into the hashtable.
 */
int quic_conn_id_add(struct quic_conn_id_set *id_set,
		     struct quic_conn_id *conn_id, u32 number, void *data,
		     u8 path_id, gfp_t gfp)
{
	struct quic_source_conn_id *s_conn_id, *pos;
	struct quic_dest_conn_id *d_conn_id;
	struct quic_common_conn_id *common;
	struct hlist_nulls_node *node;
	struct quic_shash_head *head;
	struct list_head *list;
	struct net *net;

	if (path_id && !id_set->path_active) {
		id_set->path_active = kcalloc(QUIC_MAX_PATHS,
					      sizeof(*id_set->path_active),
					      gfp);
		if (!id_set->path_active)
			return -ENOMEM;
	}

	/* Locate insertion point ordered by path ID, then sequence number. */
	list = &id_set->head;
	list_for_each_entry(common, list, list) {
		if (number == common->number &&
		    path_id == common->path_id) {
			if (quic_conn_id_cmp(&common->id, conn_id))
				return -EINVAL;
			if (!id_set->source && data) {
				d_conn_id = (struct quic_dest_conn_id *)common;
				if (crypto_memneq(d_conn_id->token, data,
						  QUIC_CONN_ID_TOKEN_LEN))
					return -EINVAL;
			}
			return 0; /* Ignore if it already exists on the list. */
		}
		if (path_id < common->path_id ||
		    (path_id == common->path_id &&
		     number < common->number)) {
			list = &common->list;
			break;
		}
	}

	if (conn_id->len > QUIC_CONN_ID_MAX_LEN)
		return -EINVAL;
	common = kzalloc(id_set->entry_size, gfp);
	if (!common)
		return -ENOMEM;
	common->id = *conn_id;
	common->number = number;
	common->path_id = path_id;
	if (!data)
		goto out;
	if (!id_set->source) {
		/* For destination connection IDs, copy the stateless reset
		 * token.
		 */
		d_conn_id = (struct quic_dest_conn_id *)common;
		memcpy(d_conn_id->token, data, QUIC_CONN_ID_TOKEN_LEN);
		goto out;
	}

	/* For source connection IDs, mark as hashed and insert into the global
	 * source connection ID hashtable.
	 */
	common->hashed = true;
	s_conn_id = (struct quic_source_conn_id *)common;
	s_conn_id->sk = data;
	net = sock_net(s_conn_id->sk);

	head = quic_source_conn_id_head(net, common->id.data, common->id.len);
	spin_lock_bh(&head->lock);

	/* Check for collision before inserting */
	hlist_nulls_for_each_entry(pos, node, &head->head, node) {
		if (net != sock_net(pos->sk))
			continue;
		if (quic_conn_id_cmp(&pos->common.id, &common->id))
			continue;
		spin_unlock_bh(&head->lock);
		kfree(common);
		WARN_ON_ONCE(1);
		return -EEXIST;
	}

	hlist_nulls_add_head_rcu(&s_conn_id->node, &head->head);
	spin_unlock_bh(&head->lock);
out:
	list_add_tail(&common->list, list);

	if (path_id) {
		if (!id_set->path_active[path_id])
			id_set->path_active[path_id] = common;
		quic_conn_id_update_count(id_set, path_id);
		return 0;
	}

	if (number == quic_conn_id_next_number(id_set, 0)) {
		if (!id_set->active)
			id_set->active = common;
		id_set->count++;
		id_set->use_count[0]++;

		/* Increment count for consecutive following IDs. */
		list_for_each_entry_continue(common, &id_set->head, list) {
			if (common->path_id || common->number != ++number)
				break;
			id_set->count++;
			id_set->use_count[0]++;
		}
	}
	return 0;
}

/* Retire a connection ID by marking it dead, then remove consecutive dead
 * entries from the head of this path's list. The entry is looked up by
 * path_id and number, and ignored if not found or already dead.
 */
void quic_conn_id_retire(struct quic_conn_id_set *id_set, u8 path_id,
			 u32 number)
{
	struct quic_common_conn_id *common, *tmp, *retired = NULL;
	struct list_head *list;

	list = &id_set->head;
	list_for_each_entry(common, list, list) {
		if (common->path_id < path_id)
			continue;
		if (common->path_id > path_id ||
		    common->number > number)
			break;
		if (common->number == number) {
			if (common->dead)
				return;
			retired = common;
			break;
		}
	}

	if (!retired)
		return;

	if (!path_id &&
	    WARN_ON_ONCE(id_set->use_count[0] <= 1))
		return;

	retired->dead = true;
	if (!path_id)
		id_set->use_count[0]--;
	else if (id_set->path_active[path_id] == retired)
		id_set->path_active[path_id] = NULL;

	list_for_each_entry_safe(common, tmp, list, list) {
		if (common->path_id < path_id)
			continue;
		if (common->path_id > path_id)
			break;
		if (!common->dead) {
			if (path_id && !id_set->path_active[path_id])
				id_set->path_active[path_id] = common;
			if (!path_id || !id_set->source)
				break;
			continue;
		}
		/* Keep the highest source CID sequence number for this path. */
		if (path_id && id_set->source &&
		    (list_is_last(&common->list, list) ||
		     tmp->path_id != path_id))
			break;
		quic_conn_id_del(common);
		if (!path_id)
			id_set->count--;
	}
	if (path_id) {
		quic_conn_id_update_count(id_set, path_id);
		return;
	}

	/* Update the active and alternate Connection IDs if retired. */
	common = list_first_entry(list, struct quic_common_conn_id, list);
	if (id_set->active == retired)
		id_set->active = common;
	if (id_set->alt == retired)
		id_set->alt = common;
}

/* Count the connection IDs that were retired out of order and are not covered
 * by prior.
 */
u8 quic_conn_id_dead_count(struct quic_conn_id_set *id_set, u32 prior)
{
	struct quic_common_conn_id *common;
	u8 count = 0;

	list_for_each_entry(common, &id_set->head, list)
		if (!common->path_id &&
		    common->dead && common->number >= prior)
			count++;
	return count;
}

struct quic_conn_id *quic_conn_id_find(struct quic_conn_id_set *id_set,
				       u8 path_id, u32 number)
{
	struct quic_common_conn_id *common;

	list_for_each_entry(common, &id_set->head, list) {
		if (common->path_id < path_id)
			continue;
		if (common->path_id > path_id ||
		    common->number > number)
			break;
		if (common->number == number)
			return &common->id;
	}
	return NULL;
}

void quic_conn_id_update_active(struct quic_conn_id_set *id_set, u32 number)
{
	struct quic_conn_id *conn_id;

	if (number == id_set->active->number)
		return;
	conn_id = quic_conn_id_find(id_set, 0, number);
	if (!conn_id || quic_conn_id_dead(conn_id))
		return;
	quic_conn_id_set_active(id_set, conn_id);
}

static void quic_conn_id_reset(struct quic_conn_id_set *id_set)
{
	id_set->path_active = NULL;
	memset(id_set->use_count, 0, sizeof(id_set->use_count));
}

void quic_conn_id_set_init(struct quic_conn_id_set *id_set, bool source)
{
	id_set->entry_size = source ? sizeof(struct quic_source_conn_id) :
				      sizeof(struct quic_dest_conn_id);
	id_set->source = source;
	INIT_LIST_HEAD(&id_set->head);
	quic_conn_id_reset(id_set);
}

void quic_conn_id_set_free(struct quic_conn_id_set *id_set)
{
	struct quic_common_conn_id *common, *tmp;

	list_for_each_entry_safe(common, tmp, &id_set->head, list)
		quic_conn_id_del(common);
	kfree(id_set->path_active);
	id_set->count = 0;
	quic_conn_id_reset(id_set);
	id_set->alt = NULL;
	id_set->active = NULL;
}

void quic_conn_id_get_param(struct quic_conn_id_set *id_set,
			    struct quic_transport_param *p)
{
	p->active_connection_id_limit = id_set->max_count;
}

void quic_conn_id_set_param(struct quic_conn_id_set *id_set,
			    struct quic_transport_param *p)
{
	id_set->max_count = p->active_connection_id_limit;
}

/* Keep the initial DCID as a dead placeholder for header sizing. */
void quic_conn_id_abandon(struct quic_conn_id_set *id_set, u8 path_id)
{
	struct quic_common_conn_id *common, *tmp;

	list_for_each_entry_safe(common, tmp, &id_set->head, list) {
		if (common->path_id != path_id)
			continue;
		if (common == id_set->active) {
			common->dead = true;
			continue;
		}
		quic_conn_id_del(common);
	}
	if (path_id && id_set->path_active)
		id_set->path_active[path_id] = NULL;
	id_set->use_count[path_id] = 0;
	if (!path_id) {
		id_set->alt = NULL;
		id_set->count = 0;
	}
}
