package io.github.diegocastroalves.keyless.formtest

import android.app.Activity
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.os.Bundle
import android.text.InputType
import android.util.SparseArray
import android.view.MotionEvent
import android.view.View
import android.view.ViewStructure
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputMethodManager
import android.widget.LinearLayout
import android.widget.TextView

/**
 * What a hostile app would do: a view that tells Android it is a web page of
 * another site (the "domain" extra) with a sign-in form, as only a browser
 * should. It shows what it was filled with ("Page got octo"): a login of
 * that site must not get here without the user being told which app asks.
 */
class ClaimActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_HIDDEN)
        val status = TextView(this).apply { text = "Page is empty" }
        val page = Page(this, intent.getStringExtra("domain") ?: "https://github.com") { status.text = "Page got $it" }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            padded()
            addView(TextView(context).apply { text = "A page in an app" })
            addView(status)
            addView(page, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, (160 * resources.displayMetrics.density).toInt()))
        })
    }

    /** Two drawn fields, a username over a password, known to Android only by what the view says of them. */
    private class Page(context: Context, private val domain: String, private val filled: (String) -> Unit) : View(context) {
        private val paint = Paint().apply {
            color = Color.GRAY
            textSize = 16 * resources.displayMetrics.density
        }
        private val values = arrayOf("", "")

        init {
            isFocusable = true
            isFocusableInTouchMode = true
            importantForAutofill = IMPORTANT_FOR_AUTOFILL_YES
            contentDescription = "Page fields"
        }

        // A text editor, as a browser's page: Android waits for the keyboard
        // before it asks for suggestions.
        override fun onCheckIsTextEditor() = true

        override fun onCreateInputConnection(info: EditorInfo): InputConnection {
            info.inputType = InputType.TYPE_CLASS_TEXT
            return BaseInputConnection(this, false)
        }

        private fun bounds(index: Int) = Rect(0, height / 2 * index, width, height / 2 * (index + 1))

        override fun onDraw(canvas: Canvas) {
            for (index in 0..1) canvas.drawText(if (index == 0) "Username" else "Password", 8f, bounds(index).exactCenterY(), paint)
        }

        override fun onProvideAutofillVirtualStructure(structure: ViewStructure, flags: Int) {
            structure.setWebDomain(domain)
            val first = structure.addChildCount(2)
            for (index in 0..1) {
                val child = structure.newChild(first + index)
                child.setAutofillId(structure.autofillId!!, index + 1)
                child.setAutofillType(AUTOFILL_TYPE_TEXT)
                child.setAutofillHints(arrayOf(if (index == 0) AUTOFILL_HINT_USERNAME else AUTOFILL_HINT_PASSWORD))
                child.setInputType(InputType.TYPE_CLASS_TEXT)
                child.setClassName("android.widget.EditText")
                val bounds = bounds(index)
                child.setDimens(bounds.left, bounds.top, 0, 0, bounds.width(), bounds.height())
                child.setVisibility(VISIBLE)
                child.setAutofillValue(AutofillValue.forText(values[index]))
            }
        }

        override fun autofill(sent: SparseArray<AutofillValue>) {
            for (index in 0..1) sent.get(index + 1)?.let { values[index] = it.textValue.toString() }
            filled("${values[0]}, password of ${values[1].length}")
        }

        override fun onTouchEvent(event: MotionEvent): Boolean {
            if (event.action == MotionEvent.ACTION_UP) {
                requestFocus()
                context.getSystemService(InputMethodManager::class.java)?.showSoftInput(this, 0)
                val index = if (event.y < height / 2) 0 else 1
                val place = IntArray(2)
                getLocationOnScreen(place)
                context.getSystemService(AutofillManager::class.java)
                    ?.notifyViewEntered(this, index + 1, bounds(index).apply { offset(place[0], place[1]) })
            }
            return true
        }
    }
}
