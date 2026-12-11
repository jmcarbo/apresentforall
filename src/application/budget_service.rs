use std::collections::BTreeMap;
use std::sync::Arc;

use crate::application::ports::{
    BudgetRepository, Clock, GroupLock, GroupRepository, PresentRepository,
};
use crate::domain::entities::{BudgetPlan, Group};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, SubgroupId, UserId};
use crate::domain::rules::{compute_budget_summary, validate_price_cents};
use crate::domain::views::BudgetSummaryView;

/// Cohesive use-case service for per-buyer private spending budgets within a group.
///
/// Budgets are strictly scoped to `(group_id, actor)` — no other group member can read
/// or modify another buyer's budget plan.
pub struct BudgetService {
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    budgets: Arc<dyn BudgetRepository>,
    group_lock: Arc<dyn GroupLock>,
    clock: Arc<dyn Clock>,
}

impl BudgetService {
    pub fn new(
        groups: Arc<dyn GroupRepository>,
        presents: Arc<dyn PresentRepository>,
        budgets: Arc<dyn BudgetRepository>,
        group_lock: Arc<dyn GroupLock>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            groups,
            presents,
            budgets,
            group_lock,
            clock,
        }
    }

    pub async fn get_my_budget(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<BudgetSummaryView, DomainError> {
        let _group_guard = self.group_lock.read_lock(group_id).await;
        let group = self.require_group_membership(actor, group_id).await?;
        let presents = self.presents.list_by_group(group_id).await?;
        let plan = self.budgets.find(group_id, actor).await?;
        Ok(compute_budget_summary(
            &group,
            actor,
            &presents,
            plan.as_ref(),
        ))
    }

    pub async fn set_my_budget(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        total_budget_cents: Option<u64>,
        subgroup_budgets: BTreeMap<SubgroupId, u64>,
    ) -> Result<BudgetSummaryView, DomainError> {
        let _group_guard = self.group_lock.lock(group_id).await;
        let group = self.require_group_membership(actor, group_id).await?;

        let validated_total = validate_price_cents(total_budget_cents)?;
        let mut validated_subgroups = BTreeMap::new();
        for (sg_id, limit) in subgroup_budgets {
            if group.find_subgroup(&sg_id).is_none() {
                return Err(DomainError::ValidationError(format!(
                    "subgroup '{sg_id}' does not exist in this group"
                )));
            }
            validate_price_cents(Some(limit))?;
            validated_subgroups.insert(sg_id, limit);
        }

        let plan = BudgetPlan {
            group_id: group.id.clone(),
            user_id: actor.clone(),
            total_budget_cents: validated_total,
            subgroup_budgets: validated_subgroups,
            updated_at: self.clock.now(),
        };

        self.budgets.save(&plan).await?;

        let presents = self.presents.list_by_group(group_id).await?;
        Ok(compute_budget_summary(&group, actor, &presents, Some(&plan)))
    }

    async fn require_group_membership(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<Group, DomainError> {
        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;

        if !group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }

        Ok(group)
    }
}
