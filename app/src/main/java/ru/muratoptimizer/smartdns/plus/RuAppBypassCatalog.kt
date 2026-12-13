package ru.muratoptimizer.smartdns.plus

import android.content.Context
import android.content.pm.PackageManager

object RuAppBypassCatalog {

    val RU_BYPASS_PACKAGES: Set<String> = linkedSetOf(
        "ru.sberbankmobile", "ru.sberbankmobile_alpha", "ru.sberbank.sberbankid", "ru.sberbank.spasibo",
        "com.sberbank.sdbol", "com.idamob.tinkoff.android", "ru.tinkoff.investing", "ru.tinkoff.mb.biz",
        "ru.tinkoff.sme", "com.tinkoff.acquiring", "ru.alfabank.mobile.android", "ru.alfabank.oavdo.amc",
        "ru.alfadirect.app", "ru.vtb24.mobilebanking.android", "ru.vtb.mobilebank", "ru.vtb.android",
        "com.vtb.mobilebank", "ru.vtb.invest", "ru.gazprombank.android.mobilebank.app", "ru.gpb.business",
        "ru.raiffeisennews", "ru.raiffeisen.rmobile", "ru.sovcomcard.halva.v1", "logo.com.mbanking",
        "ru.psbank.business", "ru.rshb.dbo", "ru.mkb.mobile", "ru.uralsib.mb", "ru.letobank.Prometheus",
        "ru.mts.money", "ru.ozon.fintech.finance", "com.yandex.bank", "com.yandex.pay", "ru.yandex.money",
        "ru.bcs.bcsbank", "ru.akbars.mobile", "ru.bspb", "ru.homecredit.mycredit", "ru.otpbank.mobile",
        "ru.rencredit.app.mobile", "ru.rosbank.android", "ru.unicredit.android", "ru.sinara.bank",
        "ru.ubrr.dbo", "ru.nspk.mirpay", "ru.nspk.sbpay",
        "ru.ozon.app.android", "ru.ozon.app.android.lite", "ru.ozon.seller", "com.wildberries.ru",
        "ru.wildberries.seller", "ru.wb.pvz", "ru.beru.android", "ru.yandex.taxi", "ru.foodfox.client",
        "com.yandex.lavka", "ru.goods.marketplace", "ru.megamarket.marketplace", "ru.instamart",
        "com.avito.android", "com.lamoda.lite", "ru.aliexpress.buyer", "com.kazanexpress.app",
        "ru.dns.shop.android", "ru.mvideo.app", "ru.eldorado.mobile", "ru.citilink.app", "ru.detmir.android",
        "ru.samokat.app", "ru.vkusvill", "ru.pyaterochka.app.browser", "ru.tander.magnit",
        "ru.perekrestok.app", "com.lenta.app", "ru.cdek.app", "com.cdek.app", "ru.pochta.android", "ru.boxberry.app",
        "ru.rostel", "ru.rostel.gosuslugi", "ru.gosuslugi.auto", "ru.gosuslugi.dom", "ru.gosuslugi.goskey",
        "ru.gosuslugi.culture", "ru.gosuslugi.pos", "ru.gosuslugi.biometrics", "ru.gosuslugi.pass",
        "ru.gosuslugi.mvd", "ru.esialk.mobile", "ru.nalog.lkfl", "com.gnivc.selfemployed", "ru.mos.app",
        "ru.mos.emias", "ru.mts.mymts", "ru.megafon.mlk", "ru.beeline.services", "ru.tele2.mytele2", "ru.yota.android"
    )

    fun findInstalledRuApps(context: Context): List<Pair<String, String>> {
        val pm = context.packageManager
        val out = mutableListOf<Pair<String, String>>()
        for (pkg in RU_BYPASS_PACKAGES) {
            try {
                val ai = pm.getApplicationInfo(pkg, 0)
                val label = pm.getApplicationLabel(ai)?.toString()?.trim().orEmpty().ifEmpty { pkg }
                out.add(label to pkg)
            } catch (_: PackageManager.NameNotFoundException) {
            } catch (_: Exception) {
            }
        }
        return out.sortedBy { it.first.lowercase() }
    }
}
