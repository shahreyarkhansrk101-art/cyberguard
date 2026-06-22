"""
CyberGuard — Billing & Integrations Router
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update
from typing import List
import stripe, json, uuid

from app.db.session import get_db
from app.models.models import Organization, Payment, Integration, User
from app.schemas.schemas import (
    CheckoutRequest, IntegrationCreate, MessageResponse,
    PaymentResponse, IntegrationResponse,
)
from app.api.v1.auth import get_current_user
from app.core.permissions import require_permission, Permission
from app.core.config import settings
import structlog

logger = structlog.get_logger(__name__)
router = APIRouter(tags=["Billing"])

stripe.api_key = settings.stripe_secret_key


# ─── Checkout ─────────────────────────────────────────────────────────────────
@router.post("/billing/checkout")
async def create_checkout(
    req:  CheckoutRequest,
    user: User = Depends(require_permission(Permission.BILLING_MANAGE)),
    db:   AsyncSession = Depends(get_db),
):
    plan_cfg = settings.plans.get(req.plan)
    if not plan_cfg or plan_cfg["price"] == 0:
        raise HTTPException(status_code=400, detail="Invalid plan for checkout.")

    # Demo mode if Stripe isn't configured
    if not settings.stripe_secret_key or "REPLACE" in settings.stripe_secret_key:
        await db.execute(
            update(Organization).where(Organization.id == user.org_id)
            .values(plan=req.plan, subscription_status="active")
        )
        db.add(Payment(
            org_id=user.org_id, plan=req.plan,
            amount_cents=plan_cfg["price"] * 100, status="demo",
        ))
        await db.commit()
        return {"message": f"[DEMO MODE] Plan upgraded to {plan_cfg['name']}. Configure Stripe keys for real payments.", "url": None}

    try:
        org_result = await db.execute(select(Organization).where(Organization.id == user.org_id))
        org = org_result.scalar_one()

        customer_id = org.stripe_customer_id
        if not customer_id:
            customer = stripe.Customer.create(email=user.email, name=org.name)
            customer_id = customer.id
            await db.execute(
                update(Organization).where(Organization.id == org.id)
                .values(stripe_customer_id=customer_id)
            )
            await db.commit()

        session = stripe.checkout.Session.create(
            customer=customer_id,
            payment_method_types=["card"],
            line_items=[{"price": plan_cfg["price_id"], "quantity": 1}],
            mode="subscription",
            success_url=req.success_url or f"{settings.app_url}/billing?success=1",
            cancel_url=req.cancel_url or f"{settings.app_url}/billing",
            metadata={"org_id": str(org.id), "plan": req.plan},
        )
        return {"url": session.url}
    except stripe.error.StripeError as e:
        logger.error("stripe_checkout_error", error=str(e))
        raise HTTPException(status_code=502, detail=f"Stripe error: {e.user_message or str(e)}")


# ─── Stripe webhook ───────────────────────────────────────────────────────────
@router.post("/billing/webhook")
async def stripe_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    payload    = await request.body()
    sig_header = request.headers.get("stripe-signature", "")

    try:
        event = stripe.Webhook.construct_event(payload, sig_header, settings.stripe_webhook_secret)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid webhook signature: {e}")

    if event["type"] == "checkout.session.completed":
        session = event["data"]["object"]
        org_id  = session.get("metadata", {}).get("org_id")
        plan    = session.get("metadata", {}).get("plan")
        if org_id and plan:
            await db.execute(
                update(Organization).where(Organization.id == org_id)
                .values(plan=plan, subscription_status="active",
                       stripe_subscription_id=session.get("subscription"))
            )
            await db.commit()
            logger.info("subscription_activated", org_id=org_id, plan=plan)

    elif event["type"] == "customer.subscription.deleted":
        sub = event["data"]["object"]
        await db.execute(
            update(Organization).where(Organization.stripe_subscription_id == sub["id"])
            .values(plan="free", subscription_status="cancelled")
        )
        await db.commit()

    return {"received": True}


# ─── Payment history ──────────────────────────────────────────────────────────
@router.get("/billing/payments", response_model=List[PaymentResponse])
async def list_payments(
    user: User = Depends(get_current_user),
    db:   AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Payment).where(Payment.org_id == user.org_id)
        .order_by(Payment.created_at.desc()).limit(50)
    )
    return result.scalars().all()


# ─── Integrations ─────────────────────────────────────────────────────────────
@router.post("/integrations", response_model=MessageResponse)
async def save_integration(
    req:  IntegrationCreate,
    user: User = Depends(require_permission(Permission.INTEGRATION_MANAGE)),
    db:   AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Integration).where(
            Integration.org_id == user.org_id, Integration.itype == req.itype
        )
    )
    existing = result.scalar_one_or_none()
    if existing:
        existing.config = req.config
        existing.name   = req.name
        existing.is_active = True
    else:
        db.add(Integration(
            org_id=user.org_id, itype=req.itype, name=req.name, config=req.config,
        ))
    await db.commit()
    return {"message": f"{req.name} integration saved."}


@router.get("/integrations", response_model=List[IntegrationResponse])
async def list_integrations(
    user: User = Depends(get_current_user),
    db:   AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Integration).where(Integration.org_id == user.org_id)
    )
    return result.scalars().all()


@router.delete("/integrations/{integration_id}", response_model=MessageResponse)
async def delete_integration(
    integration_id: uuid.UUID,
    user: User = Depends(require_permission(Permission.INTEGRATION_MANAGE)),
    db:   AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Integration).where(
            Integration.id == integration_id, Integration.org_id == user.org_id
        )
    )
    integ = result.scalar_one_or_none()
    if not integ:
        raise HTTPException(status_code=404, detail="Integration not found.")
    await db.delete(integ)
    await db.commit()
    return {"message": "Integration removed."}
