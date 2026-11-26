package com.voria.umsh.features.remotemanagement.fields

import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import androidx.compose.runtime.Composable
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.PlatformTextInputInterceptor
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.platform.PlatformTextInputSession
import com.voria.umsh.BuildConfig

/**
 * A number field that takes a minus (P4-D30). Compose's number keyboards
 * ask for unsigned digits; a latitude, an altitude or a signal threshold
 * needs a minus, so `TYPE_NUMBER_FLAG_SIGNED` is added to what the field
 * asks the keyboard for, and nothing else changes.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun SignedNumberInput(content: @Composable () -> Unit) {
    InterceptPlatformTextInput(SignedInterceptor, content)
}

@OptIn(ExperimentalComposeUiApi::class)
private object SignedInterceptor : PlatformTextInputInterceptor {
    override suspend fun interceptStartInputMethod(request: PlatformTextInputMethodRequest, nextHandler: PlatformTextInputSession): Nothing {
        val signed = object : PlatformTextInputMethodRequest {
            override fun createInputConnection(outAttributes: EditorInfo): InputConnection {
                val connection = request.createInputConnection(outAttributes)
                outAttributes.inputType = outAttributes.inputType or InputType.TYPE_NUMBER_FLAG_SIGNED
                if (BuildConfig.DEBUG) SignedNumberInputs.lastInputType = outAttributes.inputType
                return connection
            }
        }
        nextHandler.startInputMethod(signed)
    }
}

/** Debug builds: the input type the last signed field asked the keyboard for, for the connected test. */
object SignedNumberInputs {
    @Volatile
    var lastInputType: Int? = null
        internal set
}
